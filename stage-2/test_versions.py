import json
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from unittest import mock

import app


class VersionSyntaxTests(unittest.TestCase):
    def test_ecosystem_examples_parse(self):
        examples = {
            "plain": "1.2.3", "wren": "1.4.0-rc.2+exp.7",
            "heron": "1!2.0rc1", "crane": "2:0.9~rc1-1",
        }
        for ecosystem, value in examples.items():
            with self.subTest(ecosystem=ecosystem):
                self.assertIsNotNone(app.parse_version(value, ecosystem))

    def test_rejects_invalid_text_and_overlong_versions(self):
        invalid = {"plain": "1.2", "wren": "1.2.3-", "heron": "1.2.0xyz", "crane": "x1.2"}
        for ecosystem, value in invalid.items():
            with self.subTest(ecosystem=ecosystem), self.assertRaises(app.ApiError):
                app.parse_version(value, ecosystem)
        with self.assertRaises(app.ApiError):
            app.parse_version("1" * 65, "crane")

    def test_rejects_bad_ecosystem(self):
        with self.assertRaises(app.ApiError):
            app.parse_version("1.2.3", "sparrow")

    def test_ecosystem_numeric_identifier_limits(self):
        accepted = [("wren", "1.0.0-123456789"), ("heron", "1.0rc123456789"),
                    ("crane", "1.000000001-000000002")]
        rejected = [("wren", "1.0.0-012"), ("wren", "1.0.0-1234567890"),
                    ("heron", "1.0rc012"), ("heron", "1.0.post1234567890"),
                    ("crane", "1.1234567890"), ("crane", "1.0-1234567890")]
        for ecosystem, value in accepted:
            with self.subTest(ecosystem=ecosystem, value=value):
                app.parse_version(value, ecosystem)
        for ecosystem, value in rejected:
            with self.subTest(ecosystem=ecosystem, value=value), self.assertRaises(app.ApiError):
                app.parse_version(value, ecosystem)


class VersionOrderTests(unittest.TestCase):
    def assertNewer(self, ecosystem, newer, older):
        self.assertGreater(app.compare_versions(newer, older, ecosystem), 0)

    def test_plain_numeric_components(self):
        self.assertNewer("plain", "1.10.0", "1.9.0")

    def test_wren_prerelease_and_build(self):
        self.assertNewer("wren", "1.0.0", "1.0.0-rc.9")
        self.assertNewer("wren", "1.0.0-rc.10", "1.0.0-rc.2")
        self.assertEqual(0, app.compare_versions("1.0.0+one", "1.0.0+two", "wren"))
        self.assertGreater(app.compare_versions("1.0.0-2", "1.0.0-a", "wren"), 0)

    def test_heron_epoch_release_padding_and_suffix(self):
        self.assertNewer("heron", "1!0.1", "0!99.0")
        self.assertEqual(0, app.compare_versions("1.2", "1.2.0", "heron"))
        self.assertNewer("heron", "1.0.post1", "1.0")
        self.assertNewer("heron", "1.0rc1", "1.0b9")

    def test_crane_epochs_tilde_revision_and_numeric_runs(self):
        self.assertNewer("crane", "1:1.0", "1.99")
        self.assertNewer("crane", "1.0-2", "1.0-1")
        self.assertNewer("crane", "1.10", "1.9")
        self.assertLess(app.compare_versions("1.0~rc1", "1.0", "crane"), 0)
        self.assertLess(app.compare_versions("1.0~rc1", "1.0rc1", "crane"), 0)
        self.assertGreater(app.compare_versions("1.0a", "1.0", "crane"), 0)


class EcosystemModelTests(unittest.TestCase):
    def test_dashboard_is_self_contained_and_has_required_controls(self):
        self.assertIn('data-testid="dashboard-token"', app.DASHBOARD_HTML)
        self.assertIn('data-testid="dashboard-open"', app.DASHBOARD_HTML)
        self.assertIn('data-testid="exposures-ecosystem"', app.DASHBOARD_HTML)
        self.assertNotIn("https://", app.DASHBOARD_HTML)

    def test_token_role_feed_is_accepted_for_stage1_compatibility(self):
        app.validate_body("POST", "/tokens", {"role": "feed", "token": "new-feed", "day": 1})

    def test_same_package_name_has_distinct_ecosystem_key(self):
        self.assertNotEqual(app.package_key("wren", "libz"), app.package_key("crane", "libz"))

    def test_plain_deployment_response_includes_stage2_ecosystem(self):
        deployment = {"deployment_id": "d", "team_id": "t", "criticality": 1,
                      "windows": [0], "packages": {app.package_key("plain", "libz"): "1.2.3"},
                      "last_scan_day": None}
        self.assertEqual([{"ecosystem": "plain", "package": "libz", "version": "1.2.3"}],
                         app.deployment_response(deployment)["packages"])

    def test_non_plain_upgrades_to_same_target_share_a_slot(self):
        state = app.initial_state()
        state["deployments"] = {
            "d1": {"windows": [0], "packages": {app.package_key("wren", "libz"): "1.0.0"}, "criticality": 1},
            "d2": {"windows": [0], "packages": {app.package_key("wren", "libz"): "1.0.0"}, "criticality": 1},
        }
        advisory = {"advisory_id": "A", "ecosystem": "wren", "package": "libz",
                    "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}], "severity": 70,
                    "likelihood": 1, "published_day": 0, "exploited_day": None}
        state["advisories"]["A"] = advisory
        state["releases"][app.package_key("wren", "libz")] = [{"version": "1.0.0", "day": 0}, {"version": "2.0.0", "day": 0}]
        for did in ("d1", "d2"):
            app.open_exposure(state, did, "A", "1.0.0", 0)
        handler = object.__new__(app.Handler)
        status, response = handler.apply_mutation(state, "plans", None, {"day": 0, "slots": 1})
        self.assertEqual(201, status)
        self.assertEqual(2, len(response["plan"]["upgrades"]))
        self.assertEqual({"2.0.0"}, {item["version"] for item in response["plan"]["upgrades"]})

    def test_full_shared_slot_chooses_next_candidate_that_reuses_slot(self):
        state = app.initial_state()
        package = app.package_key("wren", "libz")
        state["deployments"] = {
            "d1": {"windows": [0], "packages": {package: "2.5.0"}, "criticality": 1},
            "d2": {"windows": [0], "packages": {package: "1.0.0"}, "criticality": 1},
        }
        state["advisories"]["A"] = {"advisory_id": "A", "ecosystem": "wren", "package": "libz",
            "ranges": [], "severity": 70, "likelihood": 1, "published_day": 0, "exploited_day": None}
        state["releases"][package] = [
            {"version": "1.0.0", "day": 0}, {"version": "2.0.0", "day": 0}, {"version": "3.0.0", "day": 0},
        ]
        app.open_exposure(state, "d1", "A", "2.5.0", 0)
        app.open_exposure(state, "d2", "A", "1.0.0", 0)

        status, response = object.__new__(app.Handler).apply_mutation(
            state, "plans", None, {"day": 0, "slots": 1})

        self.assertEqual(201, status)
        self.assertEqual([("d1", "3.0.0"), ("d2", "3.0.0")],
            [(item["deployment_id"], item["version"]) for item in response["plan"]["upgrades"]])

    def test_yank_uses_equivalent_version_and_blocks_plan_candidate(self):
        state = app.initial_state()
        state["releases"][app.package_key("wren", "libz")] = [
            {"version": "1.0.0", "day": 0, "yanked": False},
            {"version": "2.0.0+build.1", "day": 0, "yanked": False},
        ]
        handler = object.__new__(app.Handler)
        status, body = handler.apply_mutation(state, "yanks", None,
            {"ecosystem": "wren", "package": "libz", "version": "2.0.0+build.2", "day": 1})
        self.assertEqual((200, "2.0.0+build.1"), (status, body["yank"]["version"]))
        status, body = handler.apply_mutation(state, "yanks", None,
            {"ecosystem": "wren", "package": "libz", "version": "2.0.0", "day": 1})
        self.assertEqual("already_yanked", body["error"]["code"])

    def test_freeze_range_blocks_plan_for_deployment(self):
        state = app.initial_state()
        state["deployments"]["d1"] = {"windows": [2], "packages": {app.package_key("plain", "libz"): "1.0.0"}, "criticality": 1}
        state["advisories"]["A"] = {"advisory_id": "A", "ecosystem": "plain", "package": "libz",
            "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}], "severity": 70, "exploited_day": None}
        state["releases"][app.package_key("plain", "libz")] = [{"version": "1.0.0", "yanked": False}, {"version": "2.0.0", "yanked": False}]
        app.open_exposure(state, "d1", "A", "1.0.0", 0)
        state["freezes"] = [{"deployment_id": "d1", "from": 2, "until": 4, "day": 1}]
        status, response = object.__new__(app.Handler).apply_mutation(state, "plans", None, {"day": 2, "slots": 1})
        self.assertEqual((201, []), (status, response["plan"]["upgrades"]))

    def test_stage1_export_migration_keeps_clock_and_idempotency(self):
        # Literal Stage 1 §13 payload keys, independent of Stage 2's state schema.
        legacy = {
            "teams": {}, "deployments": {}, "tokens": {}, "used_tokens": [],
            "releases": {}, "advisories": {}, "open_exposures": {}, "exposure_history": [],
            "scans": [], "changes": [], "plans": {}, "max_day": 0, "idempotency": {},
        }
        legacy["max_day"] = 19
        legacy["releases"] = {"libz": ["1.2.3"]}
        legacy["deployments"] = {"d1": {"deployment_id": "d1", "packages": {"libz": "1.2.3"}}}
        legacy["idempotency"] = {"feed:k": {"status": 201, "response": {"release": "same"}}}
        migrated = app.decode_import_state({"state": legacy, "signature": "a" * 64}, b"stage1-key-not-available")
        self.assertEqual(19, migrated["max_day"])
        self.assertEqual(legacy["idempotency"], migrated["idempotency"])
        self.assertEqual("1.2.3", migrated["deployments"]["d1"]["packages"][app.package_key("plain", "libz")])
        self.assertEqual("1.2.3", migrated["releases"][app.package_key("plain", "libz")][0]["version"])

    def test_malformed_legacy_export_rejected_before_migration(self):
        legacy = {key: value for key, value in app.initial_state().items() if key not in {"yanks", "freezes"}}
        legacy["releases"] = {"libz": "not-a-release-list"}
        before = repr(legacy)
        with self.assertRaises(app.ApiError):
            app.decode_import_state({"state": legacy, "signature": "a" * 64}, b"source-secret")
        self.assertEqual(before, repr(legacy))

    def test_current_stage2_export_still_requires_valid_hmac(self):
        state = app.initial_state(); secret = b"local-secret"
        signature = app.hmac.new(secret, app.canonical(state).encode("utf-8"), app.hashlib.sha256).hexdigest()
        self.assertEqual(state, app.decode_import_state({"state": state, "signature": signature}, secret))
        with self.assertRaises(app.ApiError):
            app.decode_import_state({"state": state, "signature": "0" * 64}, secret)

    def test_stage1_import_http_wrapper_continuity_and_invalid_atomicity(self):
        legacy = {
            "teams": {}, "deployments": {}, "tokens": {"feed-token": {"kind": "feed"}},
            "used_tokens": ["feed-token"], "releases": {"libz": ["1.2.3"]},
            "advisories": {}, "open_exposures": {}, "exposure_history": [], "scans": [],
            "changes": [], "plans": {}, "max_day": 19,
            "idempotency": {"feed:seed": {"path": "POST /releases",
                "body": app.canonical({"package": "libz", "version": "1.2.3", "day": 4}),
                "status": 201, "response": {"release": {"package": "libz", "version": "1.2.3", "day": 4}}}},
        }
        with tempfile.TemporaryDirectory() as tempdir, mock.patch.object(app, "DB_PATH", tempdir + "/db.sqlite"), \
                mock.patch.object(app.Handler, "log_message", lambda *_: None):
            server = app.ThreadingHTTPServer(("127.0.0.1", 0), app.Handler)
            thread = threading.Thread(target=server.serve_forever, daemon=True); thread.start()
            base = f"http://127.0.0.1:{server.server_port}"
            def post(path, document, headers=None):
                request = urllib.request.Request(base + path, data=json.dumps(document).encode(),
                    headers={"Content-Type": "application/json", **(headers or {})}, method="POST")
                try:
                    response = urllib.request.urlopen(request)
                except urllib.error.HTTPError as error:
                    response = error
                return response.code, response.read()
            def get_export():
                with urllib.request.urlopen(base + "/_test/export") as response:
                    return json.loads(response.read())
            try:
                code, _ = post("/_test/import", {"state": legacy, "signature": "a" * 64})
                self.assertEqual(204, code)
                exported = get_export()["state"]
                self.assertEqual(19, exported["max_day"])
                self.assertEqual(legacy["idempotency"], exported["idempotency"])
                code, payload = post("/releases", {"package": "libz", "version": "1.2.3", "day": 4},
                    {"Authorization": "Bearer feed-token", "Idempotency-Key": "seed"})
                self.assertEqual(201, code)
                self.assertEqual(legacy["idempotency"]["feed:seed"]["response"], json.loads(payload))
                before = get_export()
                malformed_states = []
                malformed = dict(legacy); malformed["releases"] = {"libz": "bad"}
                malformed_states.append(malformed)
                for field, value in (("advisories", {"ADV-1": {}}),
                                     ("open_exposures", {"d1/A1": {}}),
                                     ("exposure_history", [{}]),
                                     ("scans", [{"deployment_id": "d1", "day": 3}]),
                                     ("scans", [{"deployment_id": "d1", "day": 3, "packages": []}])):
                    malformed = dict(legacy); malformed[field] = value
                    malformed_states.append(malformed)
                for index, malformed in enumerate(malformed_states):
                    code, _ = post("/_test/import", {"state": malformed, "signature": chr(98 + index) * 64})
                    self.assertEqual(422, code, f"malformed legacy state {index}")
                    self.assertEqual(before, get_export(), f"malformed legacy state {index} mutated DB")
            finally:
                server.shutdown(); server.server_close(); thread.join(timeout=2)


if __name__ == "__main__":
    unittest.main()
