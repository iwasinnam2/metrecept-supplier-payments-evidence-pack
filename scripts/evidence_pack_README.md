# Metrecept Evidence Pack — Offline Verification Record

## Run

```
pip install -r requirements.txt && python verify_offline.py
python verify_offline.py --format json
python verify_offline.py --report-out report.json --format json
```

No network access is required or made. `--format json` writes exactly one JSON
document to stdout. `verify_offline.py` in this folder is a byte-for-byte copy
of the tracked source `scripts/verify_evidence_pack.py`; it imports nothing
from the repository and uses only the standard library and `cryptography`.

Expected behaviour on this pack: `mechanical_integrity: VALID`, every fact
below is recomputed from raw artifacts, the closing block lists what is not
established, and the process exits `0`. Exit `1` is reserved for malformed
evidence, signature or digest failure, contradictory joins, clock metadata
disagreement and verifier errors. Exit `0` is a statement that the presented
artifacts were read and are internally consistent; it is not a compliance
grade and not a statement about any person, authority or system outside the
folder.

## What the verifier recomputes, from raw files only

1. **Ed25519 receipt signatures.** Header `alg=EdDSA`, `typ` in
   `{metrecept-receipt+jws, ohm-receipt+jws}`, `kid` present in `jwks.json`,
   64-byte signature verified over `header.payload`.
2. **Custody digest binding.** SHA-256 over each file in `local_payloads/`
   equals the manifest entry and the signed `request_sha256` /
   `response_sha256`. No raw local-payload string of 12 or more characters
   appears in any `.jws` or in `clock_proof.json`.
3. **RFC 6962 Merkle inclusion.** Each receipt leaf is
   `sha256(raw 64-byte Ed25519 signature)`. The root is recomputed from the
   raw leaf list; the metadata claim (`root_sha256`, `leaf_count`), each
   inclusion proof and the commitment digest are compared against the
   recomputation. OpenTimestamps files are checked for the container magic and
   the embedded 32-byte root only.
4. **Session and crossing facts, reconstructed from the raw ledger rows.**
   `local_payloads/ledger_snapshot.json` holds the pre-session ledger rows.
   The verifier joins each receipt to its row by
   `receipt.meter_event_id == row.event_id`, checks the row kind, the
   `path_sha256` / `request_digest` against the receipt `request_sha256`, and
   the row `pipe_usd` against the receipt `pipe_usd` with `Decimal`. It then
   recounts `event_count`, per-kind counts, `first_ts`, `last_ts` and
   `pipe_usd` (Decimal, six-place rule) over the rows, excluding any
   `kind=session` row, and compares the recount with the signed session
   receipt. Any disagreement is `SESSION_SUM_MISMATCH`.
5. **Negative controls.** `tampered_1byte.jws` must fail Ed25519
   verification; the omission fixture must contradict the signed
   `event_count` and the sealed `leaf_count`.

`checker_report.json` is shipped as an informational raw export. The verifier
does not open it and no verification result depends on it. Forging or removing
it changes no fact and no exit status.

## File manifest

| Path | Contents |
|---|---|
| `verify_offline.py`, `requirements.txt` | Standalone verifier (stdlib + `cryptography` only); no repository imports. |
| `jwks.json` | Snapshot of `/.well-known/http-message-signatures-directory`; one OKP/Ed25519 key. |
| `receipts/01_llm_crossing.jws` | `kind=cache_bypass`, model `mock`, `tokens_replayed=0`, `admit=allow`. |
| `receipts/02_api_passthrough.jws` | `kind=api_call`, `model=""`, `admit=allow`. |
| `receipts/03_session_receipt.jws` | `kind=session`, `event_count=2`, `api_calls=1`, `cache_bypasses=1`, `pipe_usd=0.005`. |
| `local_payloads/digest_manifest.json` | Per-digest encoding and SHA-256 for the four local custody files. |
| `local_payloads/01_llm_request_canonical.json`, `01_llm_response_canonical.json` | Canonical-JSON preimages for `request_sha256` / `response_sha256` of receipt 01. |
| `local_payloads/02_api_request_canonical.json`, `02_api_response_raw.bin` | Preimages for receipt 02. |
| `local_payloads/ledger_snapshot.json` | Pre-session-GET ledger rows and receipt `meter_event_id` values. Raw input for Check 4. |
| `clock_proof.json` | Slot metadata, per-receipt inclusions, OTS attestation index, sealed root. |
| `clock_slot*.ots` | OpenTimestamps proofs for the slot root; calendar-pending, not Bitcoin-confirmed. |
| `honesty.json` | Raw export of `GET /v1/public/honesty`. |
| `checker_report.json` | Raw Checker sweep export. Informational only; never opened by the verifier. |
| `negative_controls/tampered_1byte.jws` | Payload-altered copy of receipt 01; must be rejected. |
| `negative_controls/omission_test.json` | Partial-view fixture; must fail against the signed session count and the sealed slot. |

## Completeness mechanics

Live v1 receipts carry no per-receipt `seq` or `prev_hash`. Witnessed-stream
completeness is carried by signed session aggregation, hourly RFC 6962 Merkle
clock indexing and recomputable ledger joins. A claimed set whose leaf count
differs from `leaf_count`, or whose omitted leaf is present in the sealed slot,
fails deterministically.

## Field disclosures

- `request_sha256` on the `api_call` receipt is SHA-256 of the sorted JSON
  object `{service, path, query}` with default separators; `response_sha256`
  is SHA-256 of the raw downstream body bytes. Outbound POST body bytes are not
  hashed in this receipt; there is no `body_sha256` field in
  `02_api_passthrough.jws` (absent, not zero).
- Raw prompt and business strings exist only in `local_payloads/`. Merkle
  leaves hash signatures, never payloads.
- The `kid` is a brand-free RFC 7638 thumbprint. `jwks.json` was exported from
  the issuing deployment; its origin cannot be established offline.
- `clock_slot*.ots` are calendar-pending proofs. Offline verification checks
  the container magic and the embedded root bytes; it does not parse or
  validate a timestamp path. Bitcoin confirmation requires the standard
  OpenTimestamps client (`ots info`, `ots verify`) once a calendar aggregates
  on-chain.

## Epistemic boundary

| Established Offline | Not Established — Requires External Corroboration |
|---|---|
| The three JWS signatures verify under the Ed25519 key in `jwks.json`. | Accountable owner: supported identity of the key holder / pipe operator. |
| Signed digests match SHA-256 recomputed over the local custody files; raw payload strings are absent from every `.jws` and `clock_proof.json`. | Delegated authority envelope: whether a principal was authorised to cause these crossings, and within what limits. |
| Each receipt leaf is included in the sealed slot; the recomputed RFC 6962 root equals the sealed root and the leaf count claim. | Policy/control effectiveness: whether any stated policy was effective at crossing time. |
| Each `.ots` file begins with the OpenTimestamps magic and embeds the exact 32-byte sealed root. | Bitcoin block header confirmation of the slot root. |
| Omitting receipt 02 fails deterministically against the signed `event_count` and the sealed `leaf_count`; the tampered control fails Ed25519 verification. | Out-of-band route around the witnessed pipe: whether equivalent crossings occurred outside it. |
| Session facts are recomputed from raw ledger rows and compared with the signed session receipt. | Key custody and fetch origin of `jwks.json`; truth of `honesty.json` claims against live endpoints. |

Offline verification establishes cryptographic binding between the artifacts
in this folder. It establishes nothing about the persons, authority or systems
outside it.

