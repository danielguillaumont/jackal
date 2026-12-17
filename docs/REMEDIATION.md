# Remediation tracking

A debrief lists findings. A month later the client asks which of them are actually fixed.
The remediation tracker answers with evidence, not with someone's word.

## How a finding moves

| Status | Who sets it |
|---|---|
| `open` | A re-check raised it (or raised it again). |
| `in_progress`, `fixed` | The team (operator or lead), with an owner and a note. `fixed` means *reported* fixed. |
| `verified` | **Only evidence.** A re-check found the finding is no longer raised. The item names what verified it, e.g. `Test Fire run #14`. |
| `risk_accepted` | **Only the client** (a `client_observer` account), with a reason and an expiry of at most a year. The team cannot accept a risk for the client or overturn an acceptance. When it expires, the next re-check reopens the finding. |

A re-check recomputes every finding from the engagement's data. It runs automatically on every
Test Fire upload (baseline runs excluded, since they measure noise rather than readiness) and
every debrief compile, and a writer can run one with **Re-check now** or
`POST /engagements/{id}/remediation/sync`. A verified finding that comes back is reopened. Every
move and every edit is recorded in the audit chain (`remediation.synced`, `remediation.updated`).

Findings are keyed by title, which stays the same across debriefs; their F-numbers do not.

## The loop this closes

1. The Test Fire on the client's export finds detections blind: *Identity detections are blind in
   the client's own logs* opens.
2. The SOC takes it (`owner: SOC`, `in_progress`), fixes the log pipeline and marks it `fixed`.
3. The weekly CI job ([TEST_FIRE.md](TEST_FIRE.md)) uploads the next export with a scoped token.
   The detections are ready, the finding is no longer raised, and it moves to `verified` by that
   run, with no one touching the tracker.
4. If a later pipeline change breaks it again, the same upload reopens it, and readiness drift
   says which fields went missing.

The debrief shows each finding's status on a **Remediation:** line, so the client's copy says
which findings are open, in progress, accepted or verified.

## API

- `GET /engagements/{id}/remediation`: counts per status and every item.
- `POST /engagements/{id}/remediation/sync`: re-check now (operator or lead).
- `PATCH /remediation/{item_id}`: `{status, owner, note}` for the team;
  `{status: "risk_accepted", accepted_reason, accepted_until}` or `{status: "open"}` for the client.
