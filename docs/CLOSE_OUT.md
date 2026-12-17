# Close-out: disposal and the destruction certificate

An engagement collects personal data about the client's staff: OSINT findings, names and
addresses of campaign recipients, emulated sign-in telemetry. When the engagement ends, the
client (and their DPO) will ask what you kept and whether you can prove you got rid of the
rest. Close-out answers that.

## The lifecycle

| State | Meaning |
|---|---|
| `open` | Normal work. |
| `closed` | `POST /engagements/{id}/close`. The authorization gate refuses every operational action from now on. Disposal is due `JACKAL_DISPOSE_AFTER_DAYS` (default 30) later. |
| `due` | Past the disposal date. The daily job will dispose of it. |
| `on_hold` | A lead placed a legal hold (with a reason) for a dispute or investigation. Nothing is destroyed until it is released; releasing needs a recent sign-in. |
| `disposed` | Personal data destroyed; the sealed certificate is available. |

A lead can dispose of a closed engagement early (`POST /engagements/{id}/dispose`), with a recent
sign-in and the engagement's exact name typed back. The UI's **Close-out** card on the Commission
view does all of this.

Run the schedule daily, next to the database:

```bash
python scripts/dispose_due.py --actor lead@example.com          # list what is due
python scripts/dispose_due.py --actor lead@example.com --apply  # dispose of it
```

## What is destroyed

- OSINT dossier items: deleted.
- Targets: name and attributes removed; the id and kind stay, so commissions still make sense.
- Campaign recipients and simulation events: names removed, references replaced with a stable
  pseudonym, so stage counts per recipient still add up.
- Every personal string found anywhere else in the engagement's records (emulated telemetry,
  chain runs, drills, tabletop sessions, ledger notes, Mirage results): replaced.
- Compiled debrief reports: content destroyed, SHA-256 kept so a delivered copy still matches.
- The engagement's data key: destroyed (see below).

## The audit chain is not edited

The audit chain is append-only (safety invariant §2.5), and that does not change. Personal values
that must appear in it, such as a target's name when it is added or a recipient reference on a
simulation event, are written **encrypted under a per-engagement key** (AES-256-GCM, the
engagement id bound as associated data), and the chain hashes the ciphertext. Disposal destroys
the key. The values become unreadable, the audit view shows them as
`[destroyed at disposal]`, and every hash, checkpoint and receipt still verifies. This is
crypto-shredding.

Entries written before this was introduced may hold plaintext. Disposal finds them and lists
their ids in the certificate under `legacy_plaintext_entries` rather than claiming otherwise.

## The certificate

`GET /engagements/{id}/disposal/certificate` returns a document sealed with the deployment's
Ed25519 key. It is also included in the evidence bundle. It records:

- who disposed of it, when, and why (`client request` or `scheduled`);
- counts of what was destroyed, and a SHA-256 over the inventory of destroyed records;
- whether the engagement key was destroyed;
- what was **kept and why** (audit entries, commission seals, report digests, aggregate counts);
- the audit chain's validity, length and head hash at disposal.

Verify it offline with no Jackal code:

```bash
python scripts/verify_receipt.py disposal-certificate-7.json --public-key <pinned key>
```
