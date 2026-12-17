# Blockers & deferred items

Nothing is blocking the demo. These items are deliberately deferred or need the maintainer.

## Needs the maintainer
- **Vishing trainer audio.** The trainer runs on annotated transcripts only. Audio may be added to
  `fixtures/vishing_samples/` only by the maintainer, as consented or clearly synthetic recordings, with a
  `provenance.json` alongside (a test enforces this). Jackal will never generate audio itself (§2.2).
- **Detection content** lives in `fixtures/detection_catalog.json` and is maintained there, not in code.
- **`det-missing-deviceid` has no labelled positives** in `synthetic_signin_events.json`; it is tested as
  quiet on the negatives and observed firing on AiTM events with an empty `DeviceDetail.deviceId`.
- **Hosting-ASN watchlist.** `det-hosting-asn`'s KQL has a `<hosting_asns>` placeholder; the evaluator reads
  `JACKAL_HOSTING_ASNS` (default `65001`, the fixtures' documentation-range stand-in).
- **T1539** is listed in the addendum but no chain stage uses it, so it has no heatmap cell yet.
- **Real logs go through The Test Fire, not the log store.** The kill-chain log store stays synthetic; a
  client's exported Entra logs are evaluated in memory by The Test Fire and never stored.
- **Synthetic events name fixed fictional users.** Events are replayed verbatim from the fixture; the
  commissioned target is recorded on the run. Per-target templating would need fixture changes.

- **Detectability factors Jackal cannot observe** (sending-domain age, look-alike infrastructure, target MFA
  posture) are operator what-ifs; Jackal registers no domains and queries no tenant.
- **Existing demo volumes** predate the seeded AI-agent target: `make reset && make demo` to pick it up.

## Deferred (out of scope for the demo)
- **Real connectors.** SpiderFoot / BBOT / theHarvester / Burp adapters are interface stubs; the mock,
  fixture-backed connectors are the default so the demo makes no external calls.
- **SAML.** Operator SSO is OpenID Connect only (`POST /auth/oidc`, docs/SSO.md). SAML-only IdPs
  need an OIDC bridge (most offer one). Local Argon2id passwords remain for the offline demo.
- **Signing keys.** The commission HMAC key and JWT secret come from env vars; production would use a KMS/HSM
  and an asymmetric signature so the client can verify without the server secret.
- **Real message delivery.** Norman records simulation stages; it does not send email/SMS or place calls.
  Deliver through GoPhish and import the results with The Courier (`/norman/campaigns/{id}/courier/import`).
- **Roadmap:** a real local-LLM (Ollama) adapter for the assist and the
  Mirage harness (opt-in, authorized-target only — stubs exist); more probe transforms (token smuggling); a real Nmap adapter (stub exists, env-gated, never a broader network-pentest capability).
