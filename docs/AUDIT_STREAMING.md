# Audit streaming to the client's SIEM

Jackal's audit chain proves what was authorized and done, but only to someone who asks Jackal.
A regulated client's SOC wants that record in **their** SIEM, as it happens, out of reach of the
red team that produced it. Audit streaming sends every entry of an engagement's chain to an
HTTPS webhook the client controls.

## Set it up

A lead, with a recent sign-in:

```bash
curl -X POST https://jackal.example/api/engagements/7/siem-sinks \
  -H "Authorization: Bearer $LEAD_TOKEN" -H "Content-Type: application/json" \
  -d '{"name": "Client Sentinel", "url": "https://collector.client.example/jackal", "format": "json"}'
```

The response holds a `secret` (`whsec_…`), **shown once**: give it to the receiver. Jackal keeps it
encrypted. Run the worker next to the database (`docker compose --profile stream up -d`, or
`python scripts/stream_audit.py --interval 15`); a lead can also push immediately with
`POST /siem-sinks/{id}/deliver`. `GET /engagements/{id}/siem-sinks` shows each sink's cursor,
pending count, last error and next retry. `DELETE /siem-sinks/{id}` stops a stream, and that is
itself recorded in the chain, so the SIEM sees the stream end on purpose.

Creating and disabling sinks are audited (`sink.created`, `sink.disabled`).

## Delivery guarantees

- **Ordered and at-least-once.** Each sink has a cursor: the last event id the receiver
  acknowledged with a 2xx. Events go out in chain order, 100 per request. Anything else leaves the
  cursor in place and retries with exponential backoff, up to an hour. A receiver can see a
  batch twice after a timeout: de-duplicate on `hash`.
- **Verifiable without trusting Jackal.** Every event carries `prev_hash` and `hash`. The first
  event's `prev_hash` is the genesis constant (64 zeros), and each one links to the one before.
  A receiver that checks the links notices a gap, a reorder or a rewrite.
- **Private.** Payloads are sent as stored. Personal values (a target's name, a recipient
  reference) are encrypted under the engagement key, so the SIEM never holds personal data that
  disposal ([CLOSE_OUT.md](CLOSE_OUT.md)) could not destroy.
- **Safe destinations.** HTTPS only outside dev. Link-local and cloud-metadata addresses are
  always refused, and loopback is refused outside dev. Private ranges are allowed, because SIEM
  collectors usually live on one.

## Formats

`json` (default): `{"sink_id": 3, "events": [ … ]}`, each event:

```json
{"schema": "jackal.audit-event/v1", "id": 412, "engagement_id": 7, "actor_id": 2,
 "module": "approach", "action": "gate.refused",
 "payload": {"reason": "out_of_scope_target", "target_id": 9, "channel": "osint", "...": "..."},
 "payload_hash": "…", "prev_hash": "…", "hash": "…", "created_at": "2026-12-17T21:04:11+00:00"}
```

`cef`: one ArcSight CEF line per event, for collectors that expect it. Gate refusals have severity
7 and a `reason=` field, so a refusal burst is one SIEM query away.

## Verify a delivery

Headers: `X-Jackal-Timestamp` (Unix seconds), `X-Jackal-Signature: sha256=<hex>`,
`X-Jackal-Delivery` (unique per request). The signature is HMAC-SHA256 of
`timestamp + "." + raw body` under the sink secret:

```python
import hashlib, hmac, time

def verify(secret: str, headers: dict[str, str], body: bytes, tolerance: int = 300) -> bool:
    ts = headers["X-Jackal-Timestamp"]
    if abs(time.time() - int(ts)) > tolerance:
        return False  # stale: a replay
    mac = hmac.new(secret.encode(), ts.encode() + b"." + body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(headers["X-Jackal-Signature"], f"sha256={mac}")
```

Failed deliveries are counted in `jackal_audit_stream_failures_total` ([OPERATIONS.md](OPERATIONS.md)).
