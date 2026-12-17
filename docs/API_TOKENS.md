# API tokens for automation

A CI job that runs the Test Fire every week, or a SIEM that pulls the detection ledger, should not
sign in as an operator. It gets a scoped API token instead.

## Create one

In the UI: **Commission → Automation tokens**. Or over the API, with a recent sign-in (creating a
long-lived credential is a step-up action):

```
POST /auth/tokens
{"name": "weekly test fire", "scopes": ["testfire:write"], "ttl_days": 30, "engagement_id": 3}
```

The response holds the token (`jkl_<key id>_<secret>`) once. Jackal stores only a SHA-256 of the
secret, so a lost token can't be recovered: revoke it and make another. Use it as a bearer token:
`Authorization: Bearer jkl_...`.

## What a token can do

| Scope | Routes | Who can grant it |
|---|---|---|
| `testfire:write` | `POST /bianca/engagements/{id}/test-fire` | operator, lead |
| `testfire:read` | `GET /bianca/engagements/{id}/test-fire` | anyone |
| `detections:read` | `GET /bianca/sigma-pack.zip`, `GET /bianca/detection-strategies` | anyone |
| `ledger:read` | `GET /bianca/engagements/{id}/ledger`, `.../scorecard` | anyone |
| `audit:read` | `GET /engagements/{id}/audit`, `.../audit/verify`, `.../checkpoints/verify` | anyone |
| `evidence:export` | `POST /engagements/{id}/evidence-bundle` | anyone |

That table is the whole list (`TOKEN_ROUTES` in `backend/app/core/api_tokens.py`). On any other
route a token gets `403 token_route_not_allowed`, so a token can't sign in, mint tokens, change a
commission or act on a target. A test pins that no listed route is operational and none needs
step-up.

## Limits that always apply

- **Owner.** A token acts as the person who made it: their engagement memberships, their role
  (a scope their role no longer allows stops working) and their account state (a disabled owner
  disables their tokens).
- **Engagement.** A token bound to an engagement is refused on any other (`token_engagement_mismatch`).
- **Time.** At most 90 days. Revoking takes effect on the next request (`token_revoked`).
- **Audit.** Creating and revoking an engagement-bound token is recorded in that engagement's
  audit chain, and the list shows when each token was last used. A lead sees every token, to find
  and revoke a leaked one.
- **Leaks.** The secret scan (gitleaks) has a rule for `jkl_` tokens, so CI fails if one is
  committed.

## In CI

```
JACKAL_API_TOKEN=${{ secrets.JACKAL_API_TOKEN }} python scripts/test_fire.py exports/*.json \
  --fail-on degraded --upload https://jackal.example/api --engagement 3 --label "weekly CI"
```

The CLI reads the token from the environment, never from an argument, so it stays out of shell
history and process lists.
