import hashlib
import hmac
import json
import os
import re
import sqlite3
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit


ID_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")
PACKAGE_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
VERSION_RE = re.compile(r"^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$")
ECOSYSTEMS = ("plain", "wren", "heron", "crane")
STAGE1_STATE_KEYS = frozenset({
    "teams", "deployments", "tokens", "used_tokens", "releases", "advisories",
    "open_exposures", "exposure_history", "scans", "changes", "plans", "max_day", "idempotency",
})
DB_PATH = os.path.join(os.environ.get("DATA_DIR", "data"), "exposure.sqlite3")
LOCK = threading.RLock()


class ApiError(Exception):
    def __init__(self, status, code, message):
        self.status = status
        self.code = code
        self.message = message


def fail(status, code, message):
    raise ApiError(status, code, message)


def error_response(error):
    return error.status, {"error": {"code": error.code, "message": error.message}}


def connect():
    os.makedirs(os.path.dirname(os.path.abspath(DB_PATH)), exist_ok=True)
    db = sqlite3.connect(DB_PATH, timeout=30, isolation_level=None)
    db.execute("PRAGMA journal_mode=WAL")
    db.execute("PRAGMA synchronous=FULL")
    db.execute("CREATE TABLE IF NOT EXISTS app_state (id INTEGER PRIMARY KEY CHECK (id = 1), value TEXT NOT NULL)")
    db.execute("CREATE TABLE IF NOT EXISTS app_secret (id INTEGER PRIMARY KEY CHECK (id = 1), value TEXT NOT NULL)")
    db.execute("INSERT OR IGNORE INTO app_state(id, value) VALUES (1, '{}')")
    db.execute("INSERT OR IGNORE INTO app_secret(id, value) VALUES (1, lower(hex(randomblob(32))))")
    return db


def load_state(db):
    return json.loads(db.execute("SELECT value FROM app_state WHERE id = 1").fetchone()[0])


def save_state(db, state):
    value = json.dumps(state, separators=(",", ":"), sort_keys=True)
    db.execute("UPDATE app_state SET value = ? WHERE id = 1", (value,))


def state_secret(db):
    return db.execute("SELECT value FROM app_secret WHERE id = 1").fetchone()[0].encode("ascii")


def canonical(value):
    return json.dumps(value, separators=(",", ":"), sort_keys=True, ensure_ascii=False)


def require_object(value, fields, required=None):
    if not isinstance(value, dict):
        fail(422, "validation_failed", "Expected a JSON object")
    if any(key not in fields for key in value):
        fail(422, "validation_failed", "Unexpected field")
    required = fields if required is None else required
    if any(key not in value for key in required):
        fail(422, "validation_failed", "Missing required field")
    return value


def string(value, label, pattern=None):
    if not isinstance(value, str) or not value:
        fail(422, "validation_failed", label + " must be a non-empty string")
    if pattern is not None and not pattern.fullmatch(value):
        fail(422, "validation_failed", "Invalid " + label)
    return value


def integer(value, label, minimum=None, maximum=None):
    if isinstance(value, bool) or not isinstance(value, int):
        fail(422, "validation_failed", label + " must be an integer")
    if minimum is not None and value < minimum:
        fail(422, "validation_failed", label + " is out of range")
    if maximum is not None and value > maximum:
        fail(422, "validation_failed", label + " is out of range")
    return value


def ecosystem_value(value="plain"):
    if value not in ECOSYSTEMS:
        fail(422, "validation_failed", "Invalid ecosystem")
    return value


def _number(text, leading_zero=False):
    if not text or not text.isascii() or not text.isdigit() or len(text) > 9:
        return None
    if not leading_zero and len(text) > 1 and text[0] == "0":
        return None
    return int(text)


def parse_version(value, ecosystem="plain"):
    ecosystem_value(ecosystem)
    if not isinstance(value, str) or not value or len(value) > 64:
        fail(422, "validation_failed", "Invalid version")
    if ecosystem == "plain":
        match = VERSION_RE.fullmatch(value)
        if not match:
            fail(422, "validation_failed", "Invalid version")
        return tuple(int(part) for part in match.groups())
    if ecosystem == "wren":
        match = re.fullmatch(r"(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?", value)
        if not match: fail(422, "validation_failed", "Invalid version")
        nums = tuple(int(x) for x in match.groups()[:3]); pre = match.group(4)
        if pre is not None and any(x.isdigit() and _number(x) is None for x in pre.split(".")):
            fail(422, "validation_failed", "Invalid version")
        ids = None if pre is None else tuple((1, int(x)) if x.isdigit() else (0, x) for x in pre.split("."))
        return nums, ids
    if ecosystem == "heron":
        match = re.fullmatch(r"(?:(0|[1-9][0-9]{0,8})!)?([0-9]+(?:\.[0-9]+){0,4})(?:(a|b|rc)([0-9]+)|(\.post|\.dev)([0-9]+))?", value)
        if not match: fail(422, "validation_failed", "Invalid version")
        epoch = int(match.group(1) or 0); reltext = match.group(2)
        if any(_number(x) is None for x in reltext.split(".")): fail(422, "validation_failed", "Invalid version")
        rel = tuple(int(x) for x in reltext.split(".")); kind = match.group(3) or match.group(5)
        suffix_number = match.group(4) or match.group(6)
        if suffix_number is not None and _number(suffix_number) is None: fail(422, "validation_failed", "Invalid version")
        rank = {".dev": 0, "a": 1, "b": 2, "rc": 3, None: 4, ".post": 5}[kind]
        return epoch, rel, rank, int(suffix_number or 0)
    match = re.fullmatch(r"(?:(0|[1-9][0-9]{0,8}):)?([0-9A-Za-z.+~]+?)(?:-([0-9A-Za-z.+~]+))?", value)
    if not match or not match.group(2)[0].isdigit(): fail(422, "validation_failed", "Invalid version")
    epoch = int(match.group(1) or 0); upstream = match.group(2); revision = match.group(3) or "0"
    for part in (upstream, revision):
        if any(len(x) > 9 for x in re.findall(r"[0-9]+", part)): fail(422, "validation_failed", "Invalid version")
    return epoch, upstream, revision


def _crane_part_key(part):
    # Alternating non-digit and digit runs; missing runs compare as empty/zero.
    return part


def _crane_order(part, other):
    i = j = 0
    while i < len(part) or j < len(other):
        while (i < len(part) and not part[i].isdigit()) or (j < len(other) and not other[j].isdigit()):
            a = part[i] if i < len(part) and not part[i].isdigit() else ""
            b = other[j] if j < len(other) and not other[j].isdigit() else ""
            def order(ch):
                if ch == "~": return -1
                if not ch: return 0
                if ch.isalpha(): return ord(ch)
                return {".": 1000, "+": 1001}[ch]
            if order(a) != order(b): return -1 if order(a) < order(b) else 1
            if a: i += 1
            if b: j += 1
        ai, bj = i, j
        while i < len(part) and part[i].isdigit(): i += 1
        while j < len(other) and other[j].isdigit(): j += 1
        an = int(part[ai:i] or "0"); bn = int(other[bj:j] or "0")
        if an != bn: return -1 if an < bn else 1
    return 0


def compare_versions(left, right, ecosystem="plain"):
    a=parse_version(left, ecosystem); b=parse_version(right, ecosystem)
    if ecosystem == "wren":
        ka=(a[0], (1,) if a[1] is None else (0, a[1])); kb=(b[0], (1,) if b[1] is None else (0, b[1]))
    elif ecosystem == "heron":
        def hk(v):
            rel=list(v[1]);
            while len(rel)>1 and rel[-1]==0: rel.pop()
            return v[0], tuple(rel + [0] * (5-len(rel))), v[2], v[3]
        ka,kb=hk(a),hk(b)
    elif ecosystem == "crane":
        if a[0] != b[0]: return (a[0] > b[0]) - (a[0] < b[0])
        for left_part, right_part in ((a[1], b[1]), (a[2], b[2])):
            result = _crane_order(left_part, right_part)
            if result: return result
        return 0
    else: ka,kb=a,b
    return (ka > kb) - (ka < kb)


def version(value, nullable=False, ecosystem="plain"):
    if value is None and nullable:
        return None
    return parse_version(value, ecosystem)


def package_name(value):
    return string(value, "package", PACKAGE_RE)


def package_key(ecosystem, name):
    return ecosystem + "\0" + name


class VersionOrder:
    def __init__(self, value, ecosystem): self.value, self.ecosystem = value, ecosystem
    def __lt__(self, other): return compare_versions(self.value, other.value, self.ecosystem) < 0


def identifier(value, label):
    return string(value, label, ID_RE)


def day_value(value):
    return integer(value, "day", 0)


def windows_value(value):
    if not isinstance(value, list) or not value:
        fail(422, "validation_failed", "windows must be a non-empty list")
    result = [integer(item, "window", 0, 6) for item in value]
    if len(set(result)) != len(result):
        fail(422, "validation_failed", "windows must be distinct")
    return sorted(result)


def range_value(value, ecosystem="plain"):
    require_object(value, {"introduced", "fixed"})
    introduced = version(value["introduced"], nullable=True, ecosystem=ecosystem)
    fixed = version(value["fixed"], nullable=True, ecosystem=ecosystem)
    if introduced is not None and fixed is not None and compare_versions(value["introduced"], value["fixed"], ecosystem) >= 0:
        fail(422, "validation_failed", "introduced must be older than fixed")
    return {"introduced": value["introduced"], "fixed": value["fixed"]}


def in_range(candidate, item, ecosystem="plain"):
    version(candidate, ecosystem=ecosystem)
    introduced = item["introduced"]
    fixed = item["fixed"]
    return (introduced is None or compare_versions(candidate, introduced, ecosystem) >= 0) and (fixed is None or compare_versions(candidate, fixed, ecosystem) < 0)


def exposed(advisory, candidate):
    return any(in_range(candidate, item, advisory.get("ecosystem", "plain")) for item in advisory["ranges"])


def token_roles(state):
    return state.get("tokens", {})


def initial_state():
    return {
        "teams": {},
        "deployments": {},
        "tokens": {},
        "used_tokens": [],
        "releases": {},
        "yanks": {},
        "advisories": {},
        "open_exposures": {},
        "exposure_history": [],
        "scans": [],
        "changes": [],
        "plans": {},
        "freezes": [],
        "max_day": 0,
        "idempotency": {},
    }


def migrate_stage1_state(old):
    """Migrate exact Stage 1 schema; foreign HMAC cannot be checked because Stage 1 omits its random key."""
    if not isinstance(old, dict) or set(old) != STAGE1_STATE_KEYS:
        fail(422, "validation_failed", "Invalid Stage 1 state document")
    if (not all(isinstance(old[name], dict) for name in ("teams", "deployments", "tokens", "releases", "advisories", "open_exposures", "plans", "idempotency"))
            or not all(isinstance(old[name], list) for name in ("used_tokens", "exposure_history", "scans", "changes"))
            or isinstance(old["max_day"], bool) or not isinstance(old["max_day"], int) or old["max_day"] < 0):
        fail(422, "validation_failed", "Invalid Stage 1 state document")
    try:
        for name, versions in old["releases"].items():
            package_name(name)
            if not isinstance(versions, list): raise ValueError
            for value in versions: version(value)
        for deployment_id, deployment in old["deployments"].items():
            identifier(deployment_id, "deployment_id")
            if not isinstance(deployment, dict) or not isinstance(deployment.get("packages"), dict): raise ValueError
            for name, value in deployment["packages"].items(): package_name(name); version(value)
        for advisory_id, advisory in old["advisories"].items():
            identifier(advisory_id, "advisory_id")
            require_object(advisory, {"advisory_id", "package", "ranges", "severity", "likelihood", "published_day", "exploited_day"})
            if advisory["advisory_id"] != advisory_id: raise ValueError
            package_name(advisory["package"])
            if not isinstance(advisory["ranges"], list) or not advisory["ranges"]: raise ValueError
            for item in advisory["ranges"]: range_value(item)
            integer(advisory["severity"], "severity", 0, 100)
            integer(advisory["likelihood"], "likelihood", 0, 1000)
            day_value(advisory["published_day"])
            if advisory["exploited_day"] is not None: day_value(advisory["exploited_day"])
        for item in old["open_exposures"].values():
            require_object(item, {"deployment_id", "advisory_id", "package", "version", "opened_day", "fix_by"})
            identifier(item["deployment_id"], "deployment_id"); identifier(item["advisory_id"], "advisory_id")
            package_name(item["package"]); version(item["version"])
            day_value(item["opened_day"]); day_value(item["fix_by"])
        for item in old["exposure_history"]:
            require_object(item, {"deployment_id", "advisory_id", "package", "version", "opened_day", "fix_by", "closed_day"})
            identifier(item["deployment_id"], "deployment_id"); identifier(item["advisory_id"], "advisory_id")
            package_name(item["package"]); version(item["version"])
            day_value(item["opened_day"]); day_value(item["fix_by"]); day_value(item["closed_day"])
        for scan in old["scans"]:
            require_object(scan, {"deployment_id", "day", "packages"})
            identifier(scan["deployment_id"], "deployment_id"); day_value(scan["day"])
            if not isinstance(scan["packages"], dict): raise ValueError
            for name, value in scan["packages"].items(): package_name(name); version(value)
    except (ApiError, AttributeError, KeyError, TypeError, ValueError):
        fail(422, "validation_failed", "Invalid Stage 1 state document")
    state = dict(old)
    state["yanks"] = {}
    state["freezes"] = []
    for deployment in state["deployments"].values():
        deployment["packages"] = {package_key("plain", name): version for name, version in deployment["packages"].items()}
    state["releases"] = {package_key("plain", name): [
        {"version": value, "day": 0, "yanked": False} for value in versions
    ] for name, versions in state["releases"].items()}
    for advisory in state["advisories"].values(): advisory["ecosystem"] = "plain"
    for exposure in list(state["open_exposures"].values()) + state["exposure_history"]:
        exposure["ecosystem"] = "plain"
    for scan in state["scans"]:
        scan["packages"] = {package_key("plain", name): version for name, version in scan["packages"].items()}
    return state


def decode_import_state(document, secret):
    if not isinstance(document, dict) or set(document) != {"state", "signature"}:
        fail(422, "validation_failed", "Invalid state document")
    state = document["state"]
    if isinstance(state, dict) and set(state) == STAGE1_STATE_KEYS:
        if not isinstance(document["signature"], str) or not re.fullmatch(r"[0-9a-f]{64}", document["signature"]):
            fail(422, "validation_failed", "Invalid state document")
        return migrate_stage1_state(state)
    expected = hmac.new(secret, canonical(state).encode("utf-8"), hashlib.sha256).hexdigest()
    if not isinstance(document["signature"], str) or not hmac.compare_digest(expected, document["signature"]):
        fail(422, "validation_failed", "Invalid state document")
    if not isinstance(state, dict) or set(state) != set(initial_state()):
        fail(422, "validation_failed", "Invalid state document")
    return state


def validate_reset(body):
    require_object(body, {"teams", "deployments", "feed_token", "scanner_token", "ops_token"})
    if not isinstance(body["teams"], list) or not isinstance(body["deployments"], list):
        fail(422, "validation_failed", "teams and deployments must be lists")
    state = initial_state()
    all_ids = set()
    tokens = set()
    for raw in body["teams"]:
        require_object(raw, {"team_id", "token"})
        team_id = identifier(raw["team_id"], "team_id")
        token = string(raw["token"], "token")
        if team_id in all_ids or token in tokens:
            fail(422, "validation_failed", "Ids and tokens must be unique")
        all_ids.add(team_id)
        tokens.add(token)
        state["teams"][team_id] = {}
        state["tokens"][token] = {"kind": "team", "team_id": team_id}
    for name in ("feed_token", "scanner_token", "ops_token"):
        token = string(body[name], name)
        if token in tokens:
            fail(422, "validation_failed", "Ids and tokens must be unique")
        tokens.add(token)
        kind = name[:-6]
        state["tokens"][token] = {"kind": kind}
    for raw in body["deployments"]:
        require_object(raw, {"deployment_id", "team_id", "criticality", "windows"})
        deployment_id = identifier(raw["deployment_id"], "deployment_id")
        team_id = identifier(raw["team_id"], "team_id")
        criticality = integer(raw["criticality"], "criticality", 1, 5)
        windows = windows_value(raw["windows"])
        if deployment_id in all_ids:
            fail(422, "validation_failed", "Ids must be unique")
        if team_id not in state["teams"]:
            fail(422, "validation_failed", "Deployment team does not exist")
        all_ids.add(deployment_id)
        state["deployments"][deployment_id] = {
            "deployment_id": deployment_id,
            "team_id": team_id,
            "criticality": criticality,
            "windows": windows,
            "packages": {},
            "last_scan_day": None,
        }
    state["used_tokens"] = sorted(tokens)
    return state


def deployment_response(deployment):
    result = {key: deployment[key] for key in ("deployment_id", "team_id", "criticality", "windows")}
    result["packages"] = [
            {"ecosystem": name.split("\0", 1)[0], "package": name.split("\0", 1)[1], "version": deployment["packages"][name]}
        for name in sorted(deployment["packages"], key=lambda key: tuple(key.split("\0", 1)))
    ]
    result["last_scan_day"] = deployment["last_scan_day"]
    return result


def advisory_response(advisory):
    return {key: advisory[key] for key in (
        "advisory_id", "ecosystem", "package", "ranges", "severity", "likelihood", "published_day", "exploited_day"
    )}


def open_exposure(state, deployment_id, advisory_id, package_version, day):
    advisory = state["advisories"][advisory_id]
    severity = advisory["severity"]
    delay = 7 if severity >= 90 else 30 if severity >= 70 else 90 if severity >= 40 else 180
    state["open_exposures"][deployment_id + "/" + advisory_id] = {
        "deployment_id": deployment_id,
        "advisory_id": advisory_id,
        "ecosystem": advisory.get("ecosystem", "plain"),
        "package": advisory["package"],
        "version": package_version,
        "opened_day": day,
        "fix_by": day + delay,
    }


def close_exposure(state, key, day):
    exposure = state["open_exposures"].pop(key)
    exposure["closed_day"] = day
    state["exposure_history"].append(exposure)


def reconcile_deployment(state, deployment_id, day):
    deployment = state["deployments"][deployment_id]
    for advisory_id, advisory in state["advisories"].items():
        key = deployment_id + "/" + advisory_id
        package_version = deployment["packages"].get(package_key(advisory.get("ecosystem", "plain"), advisory["package"]))
        matches = package_version is not None and exposed(advisory, package_version)
        if matches and key not in state["open_exposures"]:
            open_exposure(state, deployment_id, advisory_id, package_version, day)
        elif not matches and key in state["open_exposures"]:
            close_exposure(state, key, day)
        elif matches:
            state["open_exposures"][key]["version"] = package_version


def exposed_output(state, exposure):
    advisory = state["advisories"][exposure["advisory_id"]]
    return {
        **exposure,
        "exploited": advisory["exploited_day"] is not None,
        "overdue": state["max_day"] > exposure["fix_by"],
    }


def weight(state, exposure, day):
    advisory = state["advisories"][exposure["advisory_id"]]
    deployment = state["deployments"][exposure["deployment_id"]]
    return (
        deployment["criticality"]
        * advisory["severity"]
        * (10 if advisory["exploited_day"] is not None and advisory["exploited_day"] <= day else 1)
        * (5 if day > exposure["fix_by"] else 1)
    )


def parse_json_body(handler):
    raw_length = handler.headers.get("Content-Length")
    try:
        length = int(raw_length)
    except (TypeError, ValueError):
        fail(422, "validation_failed", "Invalid Content-Length")
    if length < 0 or length > 2_000_000:
        fail(422, "validation_failed", "Invalid request body size")
    raw = handler.rfile.read(length)
    try:
        return json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        fail(422, "validation_failed", "Malformed JSON body")


def validate_body(method, path, body):
    if method == "POST" and path == "/releases":
        require_object(body, {"ecosystem", "package", "version", "day"}, {"package", "version", "day"})
        ecosystem_value(body.get("ecosystem", "plain"))
        package_name(body["package"])
        version(body["version"], ecosystem=body.get("ecosystem", "plain"))
        day_value(body["day"])
    elif method == "POST" and path == "/yanks":
        require_object(body, {"ecosystem", "package", "version", "day"}, {"package", "version", "day"})
        ecosystem_value(body.get("ecosystem", "plain")); package_name(body["package"])
        version(body["version"], ecosystem=body.get("ecosystem", "plain")); day_value(body["day"])
    elif method == "POST" and path == "/advisories":
        require_object(body, {"advisory_id", "ecosystem", "package", "ranges", "severity", "likelihood", "day"}, {"advisory_id", "package", "ranges", "severity", "likelihood", "day"})
        ecosystem = ecosystem_value(body.get("ecosystem", "plain"))
        identifier(body["advisory_id"], "advisory_id")
        package_name(body["package"])
        if not isinstance(body["ranges"], list) or not 1 <= len(body["ranges"]) <= 10:
            fail(422, "validation_failed", "ranges must contain 1 to 10 entries")
        for item in body["ranges"]:
            range_value(item, ecosystem)
        integer(body["severity"], "severity", 0, 100)
        integer(body["likelihood"], "likelihood", 0, 1000)
        day_value(body["day"])
    elif method == "POST" and path.endswith("/exploited"):
        require_object(body, {"day"})
        day_value(body["day"])
    elif method == "POST" and path.endswith("/scans"):
        require_object(body, {"day", "packages"})
        day_value(body["day"])
        if not isinstance(body["packages"], list):
            fail(422, "validation_failed", "packages must be a list")
        names = set()
        for item in body["packages"]:
            require_object(item, {"ecosystem", "package", "version"}, {"package", "version"})
            ecosystem = ecosystem_value(item.get("ecosystem", "plain"))
            name = package_name(item["package"])
            version(item["version"], ecosystem=ecosystem)
            pkey = package_key(ecosystem, name)
            if pkey in names:
                fail(422, "validation_failed", "A package may appear only once")
            names.add(pkey)
    elif method == "POST" and path.endswith("/changes"):
        require_object(body, {"day", "criticality", "windows"}, {"day"})
        day_value(body["day"])
        if "criticality" not in body and "windows" not in body:
            fail(422, "validation_failed", "A change needs criticality or windows")
        if "criticality" in body:
            integer(body["criticality"], "criticality", 1, 5)
        if "windows" in body:
            windows_value(body["windows"])
    elif method == "POST" and path == "/plans":
        require_object(body, {"day", "slots"})
        day_value(body["day"])
        integer(body["slots"], "slots", 0, 1000)
    elif method == "POST" and path == "/freezes":
        require_object(body, {"deployment_id", "from", "until", "day"})
        identifier(body["deployment_id"], "deployment_id")
        start = integer(body["from"], "from", 0); until = integer(body["until"], "until", start)
        day = day_value(body["day"])
        if start < day: fail(422, "validation_failed", "from must be at least day")
    elif method == "POST" and path == "/tokens":
        require_object(body, {"role", "feed", "scanner", "team_id", "token", "day"},
                       {"token", "day"})
        selectors = [key for key in ("role", "feed", "scanner", "team_id") if key in body]
        if len(selectors) != 1:
            fail(422, "validation_failed", "Name exactly one token recipient")
        if "role" in body and body["role"] not in ("ops", "feed", "scanner"):
            fail(422, "validation_failed", "Invalid role")
        if "feed" in body and body["feed"] is not True:
            fail(422, "validation_failed", "feed must be true")
        if "scanner" in body and body["scanner"] is not True:
            fail(422, "validation_failed", "scanner must be true")
        if "team_id" in body:
            identifier(body["team_id"], "team_id")
        string(body["token"], "token")
        day_value(body["day"])


DASHBOARD_HTML = r'''<!doctype html><html><head><meta charset="utf-8"><title>Exposure dashboard</title>
<style>body{font:16px system-ui;max-width:1100px;margin:2rem auto;padding:0 1rem;color:#17212b}label{margin-right:.5rem}input,select,button{padding:.5rem;margin:.25rem}#dashboard-error{color:#a21d24}table{border-collapse:collapse;width:100%}td,th{padding:.5rem;border-bottom:1px solid #ccd3da;text-align:left}</style></head>
<body><h1>Exposure dashboard</h1><label for="dashboard-token">Operations token</label><input id="dashboard-token" data-testid="dashboard-token" type="password" autocomplete="off">
<button id="dashboard-open" data-testid="dashboard-open">Open fleet</button><button id="dashboard-refresh" data-testid="dashboard-refresh">Refresh</button>
<p id="dashboard-error" data-testid="dashboard-error" hidden></p><main id="fleet" hidden>
<section id="summary"><p>Day <span data-testid="summary-day"></span></p><p>Open exposures <span data-testid="summary-open-exposures"></span></p><p>Overdue <span data-testid="summary-overdue"></span></p><p>Exploited open <span data-testid="summary-exploited-open"></span></p><p>Risk <span data-testid="summary-risk"></span></p></section>
<label for="exposures-ecosystem">Ecosystem</label><select id="exposures-ecosystem" data-testid="exposures-ecosystem"><option value="">Every ecosystem</option><option value="plain">plain</option><option value="wren">wren</option><option value="heron">heron</option><option value="crane">crane</option></select>
<table><thead><tr><th>Deployment</th><th>Advisory</th><th>Package</th><th>Version</th><th>Fix by</th><th>State</th></tr></thead><tbody id="exposures" data-testid="exposures"></tbody></table></main>
<script>
const token=()=>document.getElementById('dashboard-token').value;
async function get(path){return fetch(path,{headers:{Authorization:'Bearer '+token()}})}
function set(id,value){document.querySelector('[data-testid="'+id+'"]').textContent=String(value)}
function rowCell(row,text,testid){const td=document.createElement('td');td.textContent=text;td.dataset.testid=testid;row.appendChild(td)}
let opened=false;
async function load(fromOpen=false){const err=document.getElementById('dashboard-error'), fleet=document.getElementById('fleet');err.hidden=true;fleet.hidden=true;
try{const sr=await get('/summary');if(!sr.ok)throw Error('The operations token is invalid.');const summary=await sr.json();
const ecosystem=document.getElementById('exposures-ecosystem').value;const query=new URLSearchParams({limit:'50'});if(ecosystem)query.set('ecosystem',ecosystem);
const er=await get('/exposures?'+query.toString());if(!er.ok)throw Error('Could not load exposures.');const data=await er.json();
for(const [field,key] of [['day','day'],['open-exposures','open_exposures'],['overdue','overdue'],['exploited-open','exploited_open'],['risk','risk']])set('summary-'+field,summary[key]);
const body=document.getElementById('exposures');body.replaceChildren();for(const e of data.exposures){const tr=document.createElement('tr'),base='exposure-'+e.deployment_id+'/'+e.advisory_id;tr.dataset.testid=base;
rowCell(tr,e.deployment_id,base+'-deployment');rowCell(tr,e.advisory_id,base+'-advisory');rowCell(tr,(e.ecosystem||'plain')+' '+e.package,base+'-package');rowCell(tr,e.version,base+'-version');rowCell(tr,e.fix_by,base+'-due');rowCell(tr,e.exploited?'exploited':e.overdue?'overdue':'open',base+'-state');body.appendChild(tr)}fleet.hidden=false;
opened=true;
}catch(error){err.textContent=error.message;err.hidden=false}}
document.getElementById('dashboard-open').addEventListener('click',()=>load(true));document.getElementById('dashboard-refresh').addEventListener('click',()=>{if(opened)load()});document.getElementById('exposures-ecosystem').addEventListener('change',()=>{if(opened)load()});
</script></body></html>'''


def route_info(method, path):
    if method == "GET" and path == "/health":
        return "health", None, None
    if method == "GET" and path == "/dashboard":
        return "dashboard", None, None
    if path.startswith("/_test/"):
        if method == "POST" and path == "/_test/reset":
            return "reset", None, None
        if method == "GET" and path == "/_test/export":
            return "export", None, None
        if method == "POST" and path == "/_test/import":
            return "import", None, None
    if method == "POST" and path == "/tokens":
        return "tokens", "ops", None
    if method == "POST" and path == "/releases":
        return "releases", "feed", None
    if method == "POST" and path == "/yanks":
        return "yanks", "feed", None
    if method == "POST" and path == "/advisories":
        return "advisories", "feed", None
    match = re.fullmatch(r"/advisories/([^/]+)/exploited", path)
    if method == "POST" and match:
        return "exploited", "feed", unquote(match.group(1))
    match = re.fullmatch(r"/advisories/([^/]+)", path)
    if match:
        return ("get_advisory" if method == "GET" else "invalid"), "ops", unquote(match.group(1))
    match = re.fullmatch(r"/deployments/([^/]+)/scans", path)
    if method == "POST" and match:
        return "scans", "scanner", unquote(match.group(1))
    match = re.fullmatch(r"/deployments/([^/]+)/changes", path)
    if method == "POST" and match:
        return "changes", "ops", unquote(match.group(1))
    match = re.fullmatch(r"/deployments/([^/]+)", path)
    if method == "GET" and match:
        return "get_deployment", "team_or_ops", unquote(match.group(1))
    if method == "GET" and path == "/exposures":
        return "exposures", "team_or_ops", None
    if method == "POST" and path == "/plans":
        return "plans", "ops", None
    if method == "POST" and path == "/freezes":
        return "freezes", "team_or_ops", None
    if method == "GET" and path == "/summary":
        return "summary", "ops", None
    return "not_found", None, None


class Handler(BaseHTTPRequestHandler):
    server_version = "Exposure/1"

    def log_message(self, fmt, *args):
        print("%s - %s" % (self.address_string(), fmt % args), flush=True)

    def send_json(self, status, value=None):
        payload = b"" if value is None else json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        if value is not None:
            self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        if payload:
            self.wfile.write(payload)

    def send_error_value(self, status, code, message):
        self.send_json(status, {"error": {"code": code, "message": message}})

    def handle_request(self):
        parsed = urlsplit(self.path)
        path = unquote(parsed.path)
        route, permission, path_id = route_info(self.command, path)
        if route == "health":
            return self.send_json(200, {"status": "ok"})
        if route == "dashboard":
            page = DASHBOARD_HTML.encode("utf-8")
            self.send_response(200); self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(page))); self.end_headers(); self.wfile.write(page)
            return
        if route == "not_found" or route == "invalid":
            return self.send_error_value(404, "not_found", "Not found")
        with LOCK:
            db = connect()
            try:
                state = load_state(db)
                caller = None
                if permission is not None:
                    auth = self.headers.get("Authorization", "")
                    token = auth[7:] if auth.startswith("Bearer ") else ""
                    caller = token_roles(state).get(token)
                    if caller is None:
                        return self.send_error_value(401, "unauthenticated", "A valid bearer token is required")
                    kind = caller["kind"]
                    allowed = {
                        "ops": {"ops"},
                        "feed": {"feed"},
                        "scanner": {"scanner"},
                        "team_or_ops": {"team", "ops"},
                    }
                    if kind not in allowed[permission]:
                        return self.send_error_value(403, "forbidden", "Caller is not allowed to use this endpoint")
                if route in ("get_deployment", "scans", "changes"):
                    if not ID_RE.fullmatch(path_id or "") or path_id not in state["deployments"]:
                        return self.send_error_value(404, "not_found", "Deployment not found")
                    if route == "get_deployment" and caller["kind"] == "team" and caller["team_id"] != state["deployments"][path_id]["team_id"]:
                        return self.send_error_value(404, "not_found", "Deployment not found")
                if route in ("get_advisory", "exploited"):
                    if not ID_RE.fullmatch(path_id or "") or path_id not in state["advisories"]:
                        return self.send_error_value(404, "not_found", "Advisory not found")
                if route == "exposures":
                    query = parse_qs(parsed.query, keep_blank_values=True, strict_parsing=False)
                    if any(key not in {"deployment_id", "limit", "after", "ecosystem"} for key in query):
                        return self.send_error_value(422, "validation_failed", "Unexpected query parameter")
                    ecosystem_filter = query.get("ecosystem", [None])[0]
                    if ecosystem_filter is not None:
                        try: ecosystem_value(ecosystem_filter)
                        except ApiError: return self.send_error_value(422, "validation_failed", "Invalid ecosystem")
                    deployment_filter = query.get("deployment_id", [None])[0]
                    if deployment_filter is not None:
                        if not ID_RE.fullmatch(deployment_filter) or deployment_filter not in state["deployments"]:
                            return self.send_error_value(404, "not_found", "Deployment not found")
                        if caller["kind"] == "team" and state["deployments"][deployment_filter]["team_id"] != caller["team_id"]:
                            return self.send_error_value(404, "not_found", "Deployment not found")
                else:
                    query = {}
                    deployment_filter = None
                    ecosystem_filter = None
                if route == "health":
                    return self.send_json(200, {"status": "ok"})
                if route in ("reset", "import"):
                    body = parse_json_body(self)
                    if route == "reset":
                        new_state = validate_reset(body)
                        db.execute("BEGIN IMMEDIATE")
                        save_state(db, new_state)
                        db.execute("COMMIT")
                        return self.send_json(204)
                    try:
                        imported_state = decode_import_state(body, state_secret(db))
                    except ApiError:
                        return self.send_error_value(422, "validation_failed", "Invalid state document")
                    db.execute("BEGIN IMMEDIATE")
                    save_state(db, imported_state)
                    db.execute("COMMIT")
                    return self.send_json(204)
                if route == "export":
                    secret = state_secret(db)
                    signature = hmac.new(secret, canonical(state).encode("utf-8"), hashlib.sha256).hexdigest()
                    return self.send_json(200, {"state": state, "signature": signature})
                if route == "get_deployment":
                    return self.send_json(200, {"deployment": deployment_response(state["deployments"][path_id])})
                if route == "get_advisory":
                    return self.send_json(200, {"advisory": advisory_response(state["advisories"][path_id])})
                if route == "summary":
                    exposures = list(state["open_exposures"].values())
                    return self.send_json(200, {"day": state["max_day"],
                        "open_exposures": len(exposures),
                        "overdue": sum(1 for item in exposures if state["max_day"] > item["fix_by"]),
                        "exploited_open": sum(1 for item in exposures if state["advisories"][item["advisory_id"]]["exploited_day"] is not None),
                        "risk": sum(weight(state, item, state["max_day"]) for item in exposures)})
                if route == "exposures":
                    try:
                        limit = int(query.get("limit", ["100"])[0])
                    except ValueError:
                        return self.send_error_value(422, "validation_failed", "Invalid limit")
                    if limit < 1 or limit > 500:
                        return self.send_error_value(422, "validation_failed", "limit is out of range")
                    after = query.get("after", [None])[0]
                    if after is not None and (after.count("/") != 1 or any(not ID_RE.fullmatch(part) for part in after.split("/"))):
                        return self.send_error_value(422, "validation_failed", "Invalid after cursor")
                    rows = []
                    for item in state["open_exposures"].values():
                        deployment = state["deployments"][item["deployment_id"]]
                        if deployment_filter is not None and deployment_filter != item["deployment_id"]:
                            continue
                        if caller["kind"] == "team" and deployment["team_id"] != caller["team_id"]:
                            continue
                        if ecosystem_filter is not None and item.get("ecosystem", "plain") != ecosystem_filter:
                            continue
                        if after is not None and (item["deployment_id"], item["advisory_id"]) <= tuple(after.split("/")):
                            continue
                        rows.append(item)
                    rows.sort(key=lambda item: (item["deployment_id"], item["advisory_id"]))
                    has_more = len(rows) > limit
                    return self.send_json(200, {"exposures": [exposed_output(state, item) for item in rows[:limit]], "has_more": has_more})
                if route == "not_found":
                    return self.send_error_value(404, "not_found", "Not found")
                if route == "invalid":
                    return self.send_error_value(404, "not_found", "Not found")
                body = parse_json_body(self)
                validate_body(self.command, path, body)
                key = self.headers.get("Idempotency-Key")
                if key is None or not 1 <= len(key) <= 200:
                    return self.send_error_value(422, "validation_failed", "A valid Idempotency-Key is required")
                identity = kind + (":" + caller["team_id"] if kind == "team" else "")
                idem_key = identity + ":" + key
                request_digest = canonical(body)
                full_path = self.command + " " + path
                db.execute("BEGIN IMMEDIATE")
                state = load_state(db)
                previous = state["idempotency"].get(idem_key)
                if previous is not None:
                    if previous["path"] != full_path or previous["body"] != request_digest:
                        db.execute("ROLLBACK")
                        return self.send_error_value(409, "idempotency_key_reuse", "Idempotency key was already used for a different request")
                    db.execute("ROLLBACK")
                    return self.send_json(previous["status"], previous["response"])
                response_status, response = self.apply_mutation(state, route, path_id, body, caller)
                if response_status in (200, 201):
                    state["max_day"] = max(state["max_day"], body["day"])
                result = {"path": full_path, "body": request_digest, "status": response_status, "response": response}
                state["idempotency"][idem_key] = result
                save_state(db, state)
                db.execute("COMMIT")
                return self.send_json(response_status, response)
            except ApiError as error:
                if db.in_transaction:
                    db.execute("ROLLBACK")
                return self.send_json(*error_response(error))
            except Exception:
                if db.in_transaction:
                    db.execute("ROLLBACK")
                self.log_error("Unhandled request error", exc_info=True)
                return self.send_error_value(500, "internal_error", "Internal server error")
            finally:
                db.close()

    def apply_mutation(self, state, route, path_id, body, caller=None):
        day = body["day"]
        if day < state["max_day"]:
            return 409, {"error": {"code": "stale_time", "message": "day is earlier than the highest accepted day"}}
        if route == "releases":
            package = body["package"]
            ecosystem = ecosystem_value(body.get("ecosystem", "plain")); pkey = package_key(ecosystem, package)
            releases = state["releases"].setdefault(pkey, [])
            if any(compare_versions(body["version"], release["version"], ecosystem) == 0 for release in releases):
                return 409, {"error": {"code": "already_released", "message": "Release already exists"}}
            releases.append({"version": body["version"], "day": day, "yanked": False})
            releases.sort(key=lambda release: VersionOrder(release["version"], ecosystem))
            response = {"release": {"ecosystem": ecosystem, "package": package, "version": body["version"], "day": day}}
            return 201, response
        if route == "yanks":
            ecosystem = ecosystem_value(body.get("ecosystem", "plain")); pkey = package_key(ecosystem, body["package"])
            release = next((r for r in state["releases"].get(pkey, [])
                            if compare_versions(body["version"], r["version"], ecosystem) == 0), None)
            if release is None:
                return 409, {"error": {"code": "unknown_release", "message": "Release has not been published"}}
            if release.get("yanked", False):
                return 409, {"error": {"code": "already_yanked", "message": "Release is already yanked"}}
            release["yanked"] = True
            result = {"ecosystem": ecosystem, "package": body["package"], "version": release["version"], "day": day}
            return 200, {"yank": result}
        if route == "advisories":
            advisory_id = body["advisory_id"]
            if advisory_id in state["advisories"]:
                return 409, {"error": {"code": "already_exists", "message": "Advisory already exists"}}
            advisory = {"advisory_id": advisory_id, "ecosystem": ecosystem_value(body.get("ecosystem", "plain")), "package": body["package"],
                "ranges": body["ranges"], "severity": body["severity"],
                "likelihood": body["likelihood"], "published_day": day, "exploited_day": None}
            state["advisories"][advisory_id] = advisory
            for deployment_id, deployment in state["deployments"].items():
                package_version = deployment["packages"].get(package_key(advisory["ecosystem"], advisory["package"]))
                if package_version is not None and exposed(advisory, package_version):
                    open_exposure(state, deployment_id, advisory_id, package_version, day)
            return 201, {"advisory": advisory_response(advisory)}
        if route == "exploited":
            advisory = state["advisories"][path_id]
            if advisory["exploited_day"] is not None:
                return 409, {"error": {"code": "already_exploited", "message": "Advisory is already exploited"}}
            advisory["exploited_day"] = day
            return 200, {"advisory": advisory_response(advisory)}
        if route == "scans":
            deployment = state["deployments"][path_id]
            packages = {}
            for item in body["packages"]:
                ecosystem = ecosystem_value(item.get("ecosystem", "plain")); pkey = package_key(ecosystem, item["package"])
                if not any(compare_versions(item["version"], release["version"], ecosystem) == 0 for release in state["releases"].get(pkey, [])):
                    return 409, {"error": {"code": "unknown_release", "message": "Package version has not been released"}}
                packages[pkey] = item["version"]
            deployment["packages"] = packages
            deployment["last_scan_day"] = day
            state["scans"].append({"deployment_id": path_id, "day": day, "packages": packages})
            reconcile_deployment(state, path_id, day)
            return 200, {"deployment": deployment_response(deployment)}
        if route == "changes":
            deployment = state["deployments"][path_id]
            if "criticality" in body:
                deployment["criticality"] = body["criticality"]
            if "windows" in body:
                deployment["windows"] = sorted(body["windows"])
            state["changes"].append({"deployment_id": path_id, "day": day,
                "criticality": deployment["criticality"], "windows": deployment["windows"]})
            return 200, {"deployment": deployment_response(deployment)}
        if route == "tokens":
            selector = next(key for key in ("role", "feed", "scanner", "team_id") if key in body)
            if selector == "team_id":
                team_id = body["team_id"]
                if team_id not in state["teams"]:
                    return 404, {"error": {"code": "not_found", "message": "Team not found"}}
                recipient = {"kind": "team", "team_id": team_id}
                result = {"team_id": team_id, "day": day}
            else:
                kind = body["role"] if selector == "role" else selector
                if not any(item["kind"] == kind for item in state["tokens"].values()):
                    return 404, {"error": {"code": "not_found", "message": "Caller not found"}}
                recipient = {"kind": kind}
                result = {"role": kind, "day": day}
            token = body["token"]
            if token in state["used_tokens"]:
                return 409, {"error": {"code": "token_taken", "message": "Token has been used before"}}
            old = [value for value, item in state["tokens"].items() if item == recipient]
            for value in old:
                state["tokens"].pop(value, None)
            state["tokens"][token] = recipient
            state["used_tokens"].append(token)
            return 200, {"token": result}
        if route == "plans":
            if str(day) in state["plans"]:
                return 409, {"error": {"code": "already_planned", "message": "A plan already exists for this day"}}
            slots = body["slots"]
            open_items = list(state["open_exposures"].values())
            open_items = [item for item in open_items if day % 7 in state["deployments"][item["deployment_id"]]["windows"]
                and not any(f["deployment_id"] == item["deployment_id"] and f["from"] <= day <= f["until"] for f in state.get("freezes", []))
                and any(not r.get("yanked", False) and compare_versions(r["version"], item["version"], state["advisories"][item["advisory_id"]].get("ecosystem", "plain")) > 0
                    and not exposed(state["advisories"][item["advisory_id"]], r["version"])
                    for r in state["releases"].get(package_key(state["advisories"][item["advisory_id"]].get("ecosystem", "plain"), item["package"]), []))]
            open_items.sort(key=lambda item: (-weight(state, item, day), item["deployment_id"], item["advisory_id"]))
            upgrades = []
            selected = set()
            selected_slots = set()
            for item in open_items:
                advisory = state["advisories"][item["advisory_id"]]
                ecosystem = advisory.get("ecosystem", "plain")
                key = (item["deployment_id"], ecosystem, item["package"])
                if key in selected:
                    continue
                candidates = [r for r in state["releases"].get(package_key(ecosystem, item["package"]), [])
                    if not r.get("yanked", False) and compare_versions(r["version"], item["version"], ecosystem) > 0 and not exposed(advisory, r["version"])]
                if not candidates:
                    continue
                # Pick the oldest release that can still fit. A later candidate may
                # reuse a shared non-plain slot even when capacity is otherwise full.
                candidates.sort(key=lambda r: VersionOrder(r["version"], ecosystem))
                chosen = next((release for release in candidates
                    if ecosystem != "plain" and (ecosystem, item["package"], release["version"]) in selected_slots
                    or (ecosystem == "plain" and len(selected_slots) < slots)
                    or (ecosystem != "plain" and len(selected_slots) < slots)), None)
                if chosen is None:
                    continue
                slot = ("plain", len(upgrades)) if ecosystem == "plain" else (ecosystem, item["package"], chosen["version"])
                selected_slots.add(slot)
                selected.add(key)
                upgrades.append({"deployment_id": item["deployment_id"], "ecosystem": ecosystem, "package": item["package"], "version": chosen["version"]})
            plan = {"day": day, "slots": slots, "upgrades": upgrades}
            state["plans"][str(day)] = plan
            return 201, {"plan": plan}
        if route == "freezes":
            deployment_id = body["deployment_id"]
            deployment = state["deployments"].get(deployment_id)
            if deployment is None or (caller and caller["kind"] == "team" and deployment["team_id"] != caller["team_id"]):
                return 404, {"error": {"code": "not_found", "message": "Deployment not found"}}
            freeze = {key: body[key] for key in ("deployment_id", "from", "until", "day")}
            state.setdefault("freezes", []).append(freeze)
            return 201, {"freeze": freeze}
        return 404, {"error": {"code": "not_found", "message": "Not found"}}

    def do_GET(self):
        self.handle_request()

    def do_POST(self):
        self.handle_request()

    def log_error(self, message, exc_info=False):
        import traceback
        if exc_info:
            traceback.print_exc()
        else:
            print(message, flush=True)


def main():
    port = int(os.environ.get("PORT", "8080"))
    connect().close()
    server = ThreadingHTTPServer(("0.0.0.0", port), Handler)
    server.daemon_threads = True
    server.serve_forever()


if __name__ == "__main__":
    main()
