# Dark Factory Exposure: Team Loomwork

Entry for the Starfield Labs / BAND **Dark Factory Hackathon** (Dec 14 to 21, 2026).

- **Track:** `exposure`
- **Team:** Loomwork (submitted by Muhammad Hamid Raza, GitHub: Hami-d-Raza)
- **Stage reached:** 1 of 4
- **Factory:** three seats in BAND Desktop (Lead, Builder, Reviewer) on the GitHub Copilot harness

## What is in this repository

| Path | What it is |
|---|---|
| `FACTORY.md` | How the factory is set up, what it cost, what failed, how bad work is caught |
| `mandates/` | One generic mandate per seat: `lead.md`, `builder.md`, `reviewer.md` |
| `room.json` | The full BAND room download, unchanged |
| `usage.json` | Not generated — `harness usage` covers only Claude Code and Codex logs, not GitHub Copilot (see `FACTORY.md` §6) |
| `stage-1/` | The Exposure service built by the seats: `app.py`, `Dockerfile`, `RUN.md` |

## How to read this repo

1. Read `FACTORY.md` first. It explains the setup and is honest about limits.
2. Read `mandates/`. They describe how each seat works and are not tied to this task.
3. Open `room.json` to see the handoffs between `@Lead`, `@Builder` and `@Reviewer`.
4. Run `stage-1/` by following `stage-1/RUN.md`.

## Status

- All code in `stage-1/` was written by the Builder seat and reviewed by the Reviewer seat. Nothing in `stage-1/` was edited by hand.
- On the shipped checks, `harness run --stage 1` reported `claimed stage: 1`. 7 of 8 shipped stage-1 checks passed.
- One shipped check fails: `POST /tokens` with role `feed` returns 422 "Invalid role". We asked the Lead to fix it, but the Lead seat failed to start its runtime, so the fix was not made. It is left as is.
- Stages 2, 3 and 4 were not attempted.
- The stage-1 image builds from a clean container and answers `GET /health` with 200. This was checked in GitHub Codespaces after the run, because the build machine had no Docker.

## No secrets

No API keys or credentials are committed.
