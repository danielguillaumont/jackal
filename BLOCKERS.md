# Blockers & deferred items

Nothing is blocking the demo. These items are deliberately deferred or need the maintainer.

## Needs the maintainer
- **Vishing trainer audio.** The trainer runs on annotated transcripts only. Audio may be added to
  `fixtures/vishing_samples/` only by the maintainer, as consented or clearly synthetic recordings, with a
  `provenance.json` alongside (a test enforces this). Jackal will never generate audio itself (§2.2).
- **Detection content** lives in `fixtures/detection_catalog.json` and is maintained there, not in code.

## Deferred (out of scope for the demo)
- **Real connectors.** SpiderFoot / BBOT / theHarvester / Burp adapters are interface stubs; the mock,
  fixture-backed connectors are the default so the demo makes no external calls.
- **Production authentication.** Local Argon2id passwords are demo-grade; production would front
  `POST /auth/login` with SSO + enforced MFA (OIDC/SAML) and disable local passwords.
- **Signing keys.** The commission HMAC key and JWT secret come from env vars; production would use a KMS/HSM
  and an asymmetric signature so the client can verify without the server secret.
- **Real message delivery.** Norman records simulation stages; it does not send email/SMS or place calls.
