# FACTORY.md

This file describes the factory that built our stage-1 Exposure service: the seats, why we set it up this way, what it cost, what went wrong, and how it catches bad work. We are a small team and this was our first multi-agent build, so this document also says plainly where the factory fell short.

## 1. Seats

Three seats in BAND Desktop, all local agents on the same harness and model.

| Seat | Handle | Owns |
|---|---|---|
| Lead | `@Lead` | Reads the current stage's spec, splits the work, hands off with the full text pasted in, verifies evidence, writes the final report. Does not write product code. |
| Builder | `@Builder` | Implements one scoped work item at a time, commits locally, posts the full committed revision. |
| Reviewer | `@Reviewer` | Checks out the exact posted revision, runs it, compares against the full requirements, accepts or rejects with specifics. |

- **Harness:** GitHub Copilot
- **Model:** Copilot Fusion (Standard). Our Copilot Student plan only includes this option, which picks a model per task, so we cannot name the underlying model. We set the model dropdown to the Copilot default, not Auto.
- **Effort:** medium
- **Working directory for every seat:** one folder holding the kickoff checkout and the result repository.

Each seat's mandate is in `mandates/<seat>.md`. The mandates describe how a seat works (what it owns, how it hands off, when it rejects) and name nothing about this task.

## 2. How to stand it up

1. Create a free BAND account and install BAND Desktop.
2. Install the Copilot CLI (`npm install -g @github/copilot`), sign in with `copilot` then `/login`, and point BAND Desktop at `copilot.cmd` on the Integrations page.
3. Create three local agents (Lead, Builder, Reviewer) on the GitHub Copilot harness. Use the same working directory for all three.
4. Put the matching mandate file path in each seat's description: "Before any work, read and follow your mandate in `<path>/mandates/<seat>.md`".
5. Create a room, add all three seats, and send the Lead one task message containing the workspace path, the spec file path and the process.
6. Do not type anything else in the room.

## 3. Design choices and why

- **Three seats, one job each.** A planner, a builder and an independent checker is the smallest set that gives real review. We did not add more seats because quota was tight.
- **Full specification pasted into every handoff.** The Lead pastes the complete task into each handoff instead of pointing at a message id, so the Reviewer checks against the real requirements and not the Builder's summary.
- **Reviewer checks an exact commit.** The Builder posts the full committed revision, and the Reviewer must check that hash.
- **Mandates are separate from the task.** The task message carries the spec path and process. The mandates stay generic, so another team could point them at a different problem.
- **Stage folders are cumulative.** Each stage is meant to be copied from the previous one and extended. We only reached stage 1.

## 4. What the run looked like

- Lead delegated the stage-1 task to Builder with the specification.
- Builder produced `stage-1/app.py`, a `Dockerfile` and `RUN.md`, and committed locally as `23c99dc` ("Implement Exposure stage 1").
- Reviewer ran independent checks on that commit (compile, whitespace check, direct HTTP checks of the core flows, tenant isolation, token rotation, import/export, and a restart test showing data persisted in SQLite) and accepted it.
- Lead posted a final report to the human.
- BAND's board showed the stage-1 delivery task as done in about 9 minutes.
- Timing from `room.json` (times in GMT+5, Dec 19): the seats joined the room at about 07:58 and the Lead posted its final stage-1 report at 08:10, so the factory delivered stage 1 in about 12 minutes of room time.

## 5. What failed, and what we tried

1. **Antigravity seats hit a usage limit.** Our first factory used the Antigravity harness. The quota ran out after about one handoff and Builder stopped. We discarded that run, cleared the partial output, and rebuilt the seats on GitHub Copilot. Only the later run is submitted.
2. **Seats could not read files outside their folder.** In practice runs, the Builder was blocked from a repository outside its working directory. We moved the kickoff files and result repository under one folder and set that as every seat's working directory.
3. **Mandates did not reach the seats at first.** Pasted instructions were not passed to Antigravity seats, and an `AGENTS.md` file was ignored. We fixed it by putting a one-line pointer to the mandate file in each seat's description, and by telling the Lead to include the same instruction in its first handoff.
4. **No Docker on our build machine.** The seats could not run the image build. They verified by running `app.py` directly and said so in their reports. After the run, we built the image in GitHub Codespaces: the build succeeded and `GET /health` returned 200.
5. **One shipped check still fails.** `harness run --stage 1` showed 7 of 8 shipped stage-1 checks passing and `claimed stage: 1`. The failing check sends `POST /tokens` with role `feed` and gets 422 "Invalid role". At 08:41 we sent the Lead one follow-up message asking it to fix this. At 08:43 we stopped and resumed the Lead from BAND Desktop. The Lead did not answer: its runtime failed to start. We then chose not to retry, so the fix was never made. The bug is still in the committed code, so `stage-1/` is exactly what the seats produced.
6. **Human input beyond the task message.** Before the submitted run we edited the seat setup (descriptions, working folder, model settings) and did a practice run on the toy track. After stage 1 was accepted, the human sent one follow-up message describing the failing check, then stopped and resumed the Lead. The Lead never answered. The room log ends with these events, and all of it is visible in `room.json`.

## 6. Cost and time

- **Spend:** We did not see metered spend. BAND's room header showed $0.00. The seats ran on a GitHub Copilot Student plan, so we have no per-token figure.
- **usage.json:** `harness usage` reads only Claude Code and Codex session logs. Our seats ran on GitHub Copilot, so the report does not cover them. This is the model and harness information we can report: Copilot Fusion (Standard), medium effort, three seats.
- **Time:** Stage-1 delivery was about 9 minutes by BAND's task board. See section 4 for total seat time.
- **Quota:** The Antigravity attempt used up its quota almost at once. This was our main cost.

## 7. How the factory catches bad work

- The Reviewer is a separate seat and checks the exact commit hash the Builder posted.
- The Reviewer's mandate says to look for requirements the shipped checks do not cover and for code written to satisfy checks instead of the requirements.
- The Reviewer rejects with specifics (what failed, where, how it was seen) and re-checks the fix before accepting.
- The Lead verifies by evidence, not claims, and records any blocker as the stage outcome instead of asking the human.
- Honest limit: in our run the Reviewer accepted on the first pass. It did not catch the `POST /tokens` bug that the official check found afterward. Its exercised scope did not include that call, and it said some validation and error-order combinations remained unverified. A reviewer that runs the official checks against the committed revision would have caught it. That needs Docker, which we did not have locally.

## 8. What we would change next time

- Run the official harness inside the factory so the Reviewer sees the real failures.
- Use a machine with Docker, so the image build is checked by the seats.
- Choose seats and models before spending quota on practice runs.
- Check `GET`/`POST` coverage across every role and endpoint named in the spec before accepting.
