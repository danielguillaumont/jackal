# Blockers & deferred items

Nothing is blocking the demo. These items are deliberately deferred or need the maintainer.

## Needs the maintainer
- **Vishing trainer audio.** The trainer runs on annotated transcripts only. Audio may be added to
  `fixtures/vishing_samples/` only by the maintainer, as consented or clearly synthetic recordings, with a
  `provenance.json` alongside (a test enforces this). Jackal will never generate audio itself (§2.2).
- **Detection content** lives in `fixtures/detection_catalog.json` and is maintained there, not in code.
- **`det-newdomain-click` is not defined.** `chain-aitm` stage 2 cites it, but `identity_detections.json`
  has no such entry. The UI and debrief show it as an unresolved citation (a low finding) rather than
  inventing one. The mail/proxy mirror for that step already exists in Bianca's catalog (T1566.002).
- **`det-missing-deviceid` has no labelled positives** in `synthetic_signin_events.json`; it is tested as
  quiet on the negatives and observed firing on AiTM events with an empty `DeviceDetail.deviceId`.
- **Hosting-ASN watchlist.** `det-hosting-asn`'s KQL has a `<hosting_asns>` placeholder; the evaluator reads
  `JACKAL_HOSTING_ASNS` (default `65001`, the fixtures' documentation-range stand-in).
- **T1539** is listed in the addendum but no chain stage uses it, so it has no heatmap cell yet.
- **Synthetic events name fixed fictional users.** Events are replayed verbatim from the fixture; the
  commissioned target is recorded on the run. Per-target templating would need fixture changes.

- **M9 rubric cites detections that are not defined.** `detectability_rubric.json` references
  `det-lookalike-domain`, `det-impersonation` and `det-newdomain-click`, which no detection fixture defines; the
  score lists them as unresolved rather than inventing them. `det-token-replay` and `det-hosting-asn` resolve.
- **Detectability factors Jackal cannot observe** (sending-domain age, look-alike infrastructure, target MFA
  posture) are operator what-ifs; Jackal registers no domains and queries no tenant.
- **No probe uses `followed_injected_directive`** as its marker; the scorer supports it and a test covers it.
- **Existing demo volumes** predate the seeded AI-agent target: `make reset && make demo` to pick it up.

## Deferred (out of scope for the demo)
- **Real connectors.** SpiderFoot / BBOT / theHarvester / Burp adapters are interface stubs; the mock,
  fixture-backed connectors are the default so the demo makes no external calls.
- **Production authentication.** Local Argon2id passwords are demo-grade; production would front
  `POST /auth/login` with SSO + enforced MFA (OIDC/SAML) and disable local passwords.
- **Signing keys.** The commission HMAC key and JWT secret come from env vars; production would use a KMS/HSM
  and an asymmetric signature so the client can verify without the server secret.
- **Real message delivery.** Norman records simulation stages; it does not send email/SMS or place calls.
- **Roadmap:** ATT&CK Navigator + ATLAS layer export; a real local-LLM (Ollama) adapter for the assist and the
  Mirage harness (opt-in, authorized-target only — stubs exist); more probe transforms (translation, token
  smuggling); a real Nmap adapter (stub exists, env-gated, never a broader network-pentest capability).
