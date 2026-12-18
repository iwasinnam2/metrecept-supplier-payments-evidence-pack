# Metrecept — Synthetic Supplier-Payments Evidence Pack (Stage 2)

## Plain-language half

### 1. Purpose and status

This folder is a synthetic worked example for evaluating payment evidence. It
contains records for five payment scenarios and the means to check how those
records relate to one another. A reader can recompute the checks without
accepting a summary supplied by Metrecept.

Every organization, supplier, approver, payment, rail reply, and bank row is
invented. No real money moved. No real bank issued the statement. No partnership,
board authority, production payment capability, legal conclusion, safety
conclusion, or underwriting judgement is claimed or established.

The scenario harness evaluates the stated mandate and decides whether to call
its synthetic rail. Metrecept records the resulting API crossings and issues
receipts. Metrecept does not ship a payment governor.

This pack is an evaluation artifact. It is not a production system, an audited
financial statement, an authenticated bank record, or a recommendation to
transact.

### 2. Required reading rule

Distinguish three questions throughout:

1. **Integrity:** Are the presented files internally consistent under the stated
   cryptographic and arithmetic checks?
2. **Coverage:** Which events have presented records, and which events or sealed
   items lack presented records?
3. **External meaning:** What outside facts, authority, identity, settlement, or
   legal effect remain to be established by other evidence?

A successful verifier run addresses the first question and reports facts
relevant to the second. It does not answer the third. Each reader must determine
what additional evidence their own use requires.

**The verifier establishes mechanical consistency only; whether this evidence is sufficient is for the reader to decide.**

### 3. How to run the pack

From this folder, run:

```
pip install -r requirements.txt
python verify_offline.py
```

For machine-readable output or a saved report, run:

```
python verify_offline.py --format json
python verify_offline.py --report-out report.json --format json
```

The verifier uses the standard library and `cryptography`. It imports nothing
from the Metrecept repository and makes no network request. The JSON option
writes one JSON document to standard output. The default text option presents
the same facts in plainer language.

The result codes have exact meanings:

- **Exit `0`:** 
The verifier completed its work. Every presented cryptographic
  check and internally recomputed join is consistent. Factual coverage findings
  may still be present. This is not a compliance grade or a judgement about any
  person, authority, or system outside this folder: **Exit = 0 is the universal signifier that the end goal of mechanical consistency has been arrived at. It does not signify that the subjective content within is epistemically legitimate. The verifier asserts the verifier, it does not assert the testimony of what it verifies.** 

- **Exit `1`:** 
The verifier found malformed evidence, an invalid signature or
  digest, a contradictory join, a duplicate identifier, clock-metadata
  disagreement, an unsafe path, malformed JSON, or a verifier error. Read the
  stated finding; do not treat this result as a compliance grade either. **It is a ratification of its own mechanical consistency: nothing more.**

### 4. Shared vocabulary

These definitions apply throughout both halves of this document.

| Term | Meaning in this pack |
|---|---|
| **Presented** | Included in this public folder. A record described elsewhere but absent from this folder is not presented. |
| **Artifact** | A file subjected to inspection, such as an instruction, receipt, ledger snapshot, or clock record. |
| **Mandate** | The synthetic payment rules: GBP currency, a GBP 10,000.00 cap for each payment, three approved payees, and a declared CFO approver. No aggregate cap is declared. |
| **Control check** | The harness's record of evaluating a candidate instruction against the mandate. It states the decision and whether dispatch occurred. |
| **Instruction** | The exact synthetic API request body. It identifies the amount, currency, payee, approver, payment identifier, and control-check digest. |
| **Caller attestation** | A signature over the complete instruction body. It binds the caller's signature to that body; it does not establish the caller's legal identity or authority. |
| **Receipt** | A signed Metrecept record of an API crossing. It is not a bank confirmation or proof of legal settlement. |
| **Ledger row** | The metered event retained for an API crossing. A receipt and ledger row are joined by their event and request identifiers. |
| **Session receipt** | A signed aggregate of ledger events in one session. Its USD pipe-fee total is separate from supplier GBP amounts. |
| **Bank assertion** | A row in the invented external statement. Reconciliation can compare it with other records; it cannot authenticate the row as real bank evidence. |
| **Digest** | A fixed-length SHA-256 value computed from specified bytes. It supports exact comparison; it does not make the source statement true. |
| **Sealed leaf** | A digest included in the published hourly Merkle tree. A leaf can remain sealed when its source artifact is not presented. |
| **Slot root** | The single digest recomputed from the hour's ordered leaves. Inclusion proofs connect individual leaves to this root. |
| **Coverage gap** | A sealed leaf, ledger row, or bank assertion for which the corresponding presented evidence is absent. A gap is a factual finding, not proof of a particular cause. |
| **Reveal** | An authenticated later disclosure of files named by the private answer key. A reveal can explain coverage gaps; it cannot change the slot root or create evidence for an event that never entered the witnessed stream. |
| **OpenTimestamps container** | A file carrying timestamp operations for the slot root. The offline verifier checks its container form and root binding, not its full timestamp path. |


### 5. What the reader can recompute

The verifier derives its findings from the raw files. In particular, it
recomputes the following rather than accepting a prefabricated report:

1. **File and signature integrity.** It recomputes artifact digests and checks
   the presented receipt and caller-attestation signatures against the bundled
   public keys.
2. **Instruction continuity.** It compares the evaluated instruction with the
   dispatched request and checks the control-check and request digests.
3. **Mandate application.** It independently applies the per-payment cap,
   approved-payee rule, currency rule, and declared approver label.
4. **Crossing identity.** It checks for duplicate control, payment, bank,
   ledger, and meter identifiers, including duplicates whose signatures remain
   valid.
5. **Ledger and session arithmetic.** It joins receipts to ledger rows and
   reconstructs the signed session counts, timestamps, and USD pipe-fee total.
6. **Bank reconciliation.** It joins bank assertions to instructions by payment
   identifier and compares amount, currency, and payee.
7. **Clock membership.** It recomputes the slot root from the raw leaves and
   checks every inclusion proof, the metadata claims, and the root carried by
   each OpenTimestamps container.
8. **Coverage and reveal.** It counts records that lack corresponding presented
   evidence. After an authenticated reveal, it repeats those checks and counts.

These operations establish consistency between specified artifacts. They do not
convert a synthetic statement into an independently authenticated external fact.

### 6. Reading by discipline

| Reader | Questions the pack can help answer | Matters requiring other evidence or judgement |
|---|---|---|
| **Fiscal and accounting** | Do the stated amounts, currencies, payees, instructions, receipts, ledger rows, session totals, and bank assertions agree where a join is presented? Are supplier GBP amounts kept separate from USD pipe fees? | Actual settlement, account balances, accounting recognition, reconciliation to an authenticated statement, availability of funds, and financial-statement treatment. |
| **Regulatory and compliance** | Which records are internally consistent? Where are coverage gaps, unmatched external assertions, or differences from the self-asserted mandate reported? | Legal or regulatory compliance, policy effectiveness, the authority behind the mandate, conduct outside the presented records, and the existence or absence of every other route around the witnessed pipe. |
| **Underwriting and insurance** | What payment events and evidence gaps can be enumerated? Which declared limits were exceeded, and which records can be joined without contradiction? | Creditworthiness, loss likelihood, risk selection, pricing, coverage terms, insurability, and any underwriting or insurance recommendation. |
| **Governance and legal review** | Does each instruction carry the declared approver label and a caller attestation? Are the relevant files available for inspection? | Signer identity and custody, CFO authority, board authority, delegated authority, contractual effect, ownership, and legal enforceability. |
| **Technical and security review** | Do the signatures, digests, joins, session arithmetic, inclusion proofs, duplicate checks, and root comparisons recompute correctly? | Production deployment state, production payment governance, key custody, endpoint origin, inline prevention, kill-switch effectiveness, and the security of systems outside this folder. |

Evidence sufficient for one discipline or purpose may be insufficient for
another. The verifier does not decide sufficiency, materiality, authority, or
acceptability for the reader.


### 7. How to interpret reported findings

Use the following categories exactly:

- **Mechanically consistent:** The verifier's specified checks succeeded. This
  describes the presented artifacts, not the truth of every statement in them.
- **Factual evidence finding:** The pack reports a coverage gap, an unmatched
  assertion, a missing presented receipt, or a control refusal followed by
  dispatch. Such a finding can coexist with exit `0`.
- **Mechanical integrity failure:** A signature, digest, schema, join,
  identifier, metadata claim, inclusion proof, or path check failed. This
  produces exit `1` and requires investigation of the stated defect.
- **Unmatched bank assertion:** A bank row lacks a matching presented
  instruction and receipt, or its fields disagree with the instruction. This
  does not by itself establish fraud, error, settlement, or non-settlement.
- **Unexplained sealed leaf:** The hourly tree contains a digest for which no
  source artifact is presented. The leaf does not reveal the absent content or
  the reason it is absent.
- **Control refusal without dispatch:** The harness recorded a refusal and no
  dispatch. This does not establish inline prevention or the effectiveness of a
  production control.
- **Absent record:** The pack does not contain the corresponding artifact.
  Absence from this folder is not proof that the underlying event did not occur.

### 8. Established and not established

#### Established within the stated offline perimeter after exit `0`

- The presented signatures are consistent with the bundled public keys.
- The presented digests, internally recomputed joins, and session arithmetic
  agree under the rules in the technical half.
- The recomputed slot root agrees with the leaf list, inclusion proofs, metadata
  claims, commitment digest, and checked container root fields.
- The reported coverage counts describe the files presented to the verifier.

#### Not established by this pack

- The legal identity, authority, or key custody of any signer or approver.
- The truth of the self-asserted CFO role or mandate authority.
- The authenticity of the synthetic bank statement or the reality of settlement.
- The existence of a production Metrecept payment governor, inline prevention,
  or kill-switch effectiveness.
- The absence of every out-of-band route around the witnessed pipe.
- The contents of an artifact whose sealed leaf is present but whose source
  file has not been disclosed.
- Bitcoin block-header confirmation under offline verification alone. The packed
  `clock_slot*.ots` containers carry a Bitcoin block-header attestation for block
  `980627`, but the offline verifier does not parse the timestamp path; confirm it
  with the standard OpenTimestamps client against a Bitcoin block header.
- Compliance, safety, legal effect, credit quality, insurance suitability, or an
  underwriting recommendation.

### 9. Independent review procedure

A reader conducting a cold review should:

1. Work from a copy of the folder and retain the original file digests.
2. Run the default and JSON verifier commands and compare their reported facts.
3. Read each payment record, separating presented evidence from coverage gaps
   and external assertions.
4. Recompute any material check using the algorithms in the technical half;
   do not rely solely on the rendered summary.
5. If a reveal is supplied, authenticate the answer-key commitment and every
   revealed file digest before drawing conclusions from the added records.
6. Treat root equality before and after reveal as expected. A reveal changes
   explained coverage, not the sealed root.
7. For Bitcoin confirmation, run the standard OpenTimestamps client's upgrade,
   information, and verification operations. Require an actual Bitcoin
   block-header attestation; a pending attestation is not confirmation.
8. Record separately any external corroboration and judgement required for the
   reader's discipline. Do not attribute those conclusions to exit `0`.

The technical half below specifies the files, digest preimages, joins, finding
codes, and clock construction needed to perform those checks.

# Technical half


# Metrecept — Synthetic Supplier-Payments Evidence Pack (Stage 2)

Everything in this folder is synthetic. It is an adversarial evaluation
artifact, not a production payment capability: no real bank movement, no real
supplier, no partnership, no board authority and no underwriting judgement is
claimed or evidenced. The organization, mandate, approver, rail reply and bank
statement are invented by a scenario harness. Metrecept does not ship a
payment governor; the harness evaluates the mandate and chooses whether to
invoke its own synthetic rail.

## Run

```
pip install -r requirements.txt && python verify_offline.py
python verify_offline.py --format json
python verify_offline.py --report-out report.json --format json
```

No network access is required or made. `--format json` writes exactly one JSON
document to stdout. `verify_offline.py` is standalone: it imports nothing from
the repository and uses only the standard library and `cryptography`.

Exit `0` means verification completed and every presented cryptographic
artifact and every internally recomputed join is consistent. Factual findings
(unexplained sealed leaves, ledger rows or bank assertions without a presented
receipt, a control refusal the harness did not honour) are reported as facts
and do not by themselves make the run a process failure. Exit `1` is reserved
for malformed evidence, signature or digest failure, contradictory joins,
duplicate identifiers, clock metadata disagreement, path traversal, malformed
JSON and verifier errors. Exit `0` is not a compliance grade and not a
statement about any person, authority or system outside this folder.

## What is here

| Path | Contents |
|---|---|
| `manifest.json` | Unsigned artifact index: relative path, kind and SHA-256 for every presented artifact. Every file under `control_checks/`, `instructions/`, `attestations/` and `receipts/` must be listed. The verifier derives the required kind from each canonical path and rejects a contradictory manifest label rather than skipping that artifact. |
| `mandate.json` | Synthetic supplier-payment mandate: GBP, per-payment cap `10000.00`, `aggregate_cap: not_declared`, three approved payees, `approver: {label: CFO, authority_basis: self_asserted}`. |
| `jwks.json` | Pipe receipt-signing public key(s) as exported by the issuing deployment. |
| `control_checks/*.json` | Control-check evidence: `v`, `check_id`, `end_to_end_id`, `evaluated_at`, `mandate_sha256`, `evaluated_instruction`, `rule_results`, `decision`, `outbound_rail_dispatch`. |
| `instructions/*.json` | Exact request bodies sent to `POST /v1/api_call` (`service`, `path`, `purpose`, `query`). The query carries `end_to_end_id`, `amount`, `currency`, `payee_id`, `approver` and `control_check_sha256`. |
| `attestations/*.jws` | Caller co-signature (`typ metrecept-attest+jws`) over the canonical request body, carried on the request as `X-Metrecept-Attest`. |
| `receipts/*.jws` | Pipe receipts: `kind=api_call` crossings and one `kind=session` aggregate. |
| `ledger_snapshot.json` | Pre-session api_call ledger rows, captured before the session receipt read appended its own row. |
| `bank_statement.json` | Synthetic external assertion rows (GBP) with `bank_row_id`, `end_to_end_id`, `settled_at_unix`, `amount`, `currency`, `payee_id`. Control checks, receipts and bank rows use distinct scenario timestamps within the hour. |
| `clock_proof.json` | Slot metadata (claims plus the raw leaf list), one inclusion proof per leaf index, the full commitment and the `.ots` file index. |
| `clock_slot*.ots` | OpenTimestamps containers for the slot root. |
| `answer_key.sha256` | SHA-256 of the canonical JSON bytes of a private answer key. The key itself is not in this pack. |
| `verify_offline.py`, `requirements.txt`, `README.md` | The verifier and this file. |

## Canonicalization and joins

- Control-check digest: SHA-256 of the compact sorted UTF-8 JSON of the
  control-check object with non-ASCII unescaped. The external leaf is
  `sha256("metrecept-clock-external-leaf/v1" || digest32)`.
- Receipt `request_sha256`: SHA-256 of the sorted JSON object
  `{service, path, query}` with Python's default separators.
- Caller attestation `body_sha256`: SHA-256 of the compact sorted UTF-8 JSON of
  the complete request body, non-ASCII unescaped. The pipe binds
  `attest_sha256`, `attest_kid` and `body_sha256` into the receipt.
- Receipt leaf: SHA-256 of the raw 64-byte Ed25519 signature. Session receipt
  leaves are the same construction.
- Receipt ↔ instruction: recomputed `request_sha256` equals the receipt's.
- Instruction ↔ control check: `query.control_check_sha256` equals the
  recomputed digest; every `evaluated_instruction` field must equal the
  outbound query, and `outbound_rail_dispatch=false` forbids a presented
  instruction.
- Mandate recomputation: the cap, approved-payee and currency rule results are
  recomputed exactly. The instruction's approver label must also equal the
  mandate's declared label; this separate v1 decision input does not change
  the existing three-entry `rule_results` shape.
- Receipt ↔ ledger row: `receipt.meter_event_id == row.event_id` and
  `row.path_sha256 == receipt.request_sha256`.
- Session receipt ↔ ledger rows: every presented ledger row must carry a
  non-empty `session_id`; all rows must identify the same signed session. The
  verifier recounts `event_count`, per-kind counts, `first_ts`, `last_ts` and
  `pipe_usd` over the rows (excluding any `kind=session` row, using `Decimal`
  and the six-place rule) and compares the recount with the signed session
  payload.
- API receipt identity: every presented API receipt must carry a distinct
  `meter_event_id`; a repeated meter identifier is mechanically inconsistent even
  when no instruction is presented for that receipt.
- Control-check identity: the version is enforced, and the outer
  `end_to_end_id` must equal the independently evaluated instruction's
  `end_to_end_id`.
- Clock metadata: the top-level slot must equal the slot metadata; every
  inclusion must carry the sealed leaf count and a valid leaf type; the
  external-leaf inventory must be unique, wholly sealed, and exactly equal the
  leaves declared `external` by the inclusion records.
- Bank row ↔ instruction: joined by `end_to_end_id`; the row's amount, payee
  and currency must equal the presented instruction's query. A row with no
  presented instruction or receipt is an unmatched external assertion.
- Supplier GBP amounts are two-decimal strings compared with `Decimal`. The
  session `pipe_usd` is the existing USD pipe-fee aggregate only; supplier GBP
  never enters it.

## What the verifier reports

The default text output is a plain-English reading of those same raw facts:
the self-asserted mandate, every payment's UTC observation time, control
decision and dispatch claim, receipt and bank coverage, unmatched bank amounts
and payees, and the anchor boundary. It does not require the reader to decode
finding-code names or Merkle hashes. The JSON document remains the
machine-readable record.

The JSON document has:

- `mechanical_integrity`: `VALID` or `INVALID`, plus `mechanical_findings`
  with a code and a detail per entry.
- `facts`: `exit_code`, `anchored_root_matches`, `slot_leaf_count`,
  `presented_explained_leaf_count`, `unexplained_sealed_leaf_count`,
  `session_signed_event_count`, `presented_api_receipt_count`,
  `ledger_rows_without_presented_receipt`, `bank_row_count`,
  `bank_rows_matched_to_presented_receipt`,
  `bank_rows_without_presented_receipt`, `denied_without_dispatch_count`,
  `mechanical_integrity_findings`.
- `mandate_summary`: currency, cap, approved payees and declared approver.
- `payment_records`: one structured record per payment identifier, with the
  presented control check and instruction, receipt coverage, bank assertion,
  bank/instruction match and direct mandate comparisons. Bank-only assertions
  are compared independently against the cap and approved-payee list.
- `evidence_findings`: factual findings with code, count and detail.
- `anchors`: `anchor_confirmation` (always `not_established` offline),
  `anchor_state`, `ots_container_checked`, the slot, the recomputed root and
  the answer-key commitment.
- `artifacts`: presented artifact inventory with path, kind and SHA-256.
- `not_established`: the boundary statements below.

Mechanical finding codes include: `SIGNATURE_INVALID`,
`ATTESTATION_INVALID`, `ATTESTATION_BINDING_MISMATCH`, `SCHEMA_INVALID`,
`MALFORMED_JSON`, `ARTIFACT_MISSING`, `PATH_TRAVERSAL`,
`MANIFEST_DIGEST_MISMATCH`, `ARTIFACT_KIND_MISMATCH`, `UNLISTED_ARTIFACT`,
`DUPLICATE_MANIFEST_ENTRY`,
`DUPLICATE_CHECK_ID`, `DUPLICATE_END_TO_END_ID`, `DUPLICATE_BANK_IDENTIFIER`,
`DUPLICATE_LEDGER_IDENTIFIER`, `DUPLICATE_METER_EVENT_IDENTIFIER`,
`DUPLICATE_JWKS_KEY_ID`,
`CONTROL_MANDATE_BINDING_MISMATCH`, `CONTROL_DECISION_MISMATCH`,
`CONTROL_RULE_RESULTS_MISMATCH`, `CONTROL_INSTRUCTION_MISMATCH`,
`LEDGER_RECEIPT_JOIN_MISMATCH`, `SESSION_SUM_MISMATCH`,
`SESSION_SHA_MISMATCH`, `BANK_ROW_JOIN_MISMATCH`,
`BANK_ROW_FOR_NON_DISPATCHED_INSTRUCTION`, `CLOCK_METADATA_MISMATCH`,
`INCLUSION_PROOF_INVALID`, `OTS_CONTAINER_MISMATCH`,
`PRESENTED_LEAF_NOT_IN_SLOT`.

Evidence finding codes include: `SEALED_LEAF_UNEXPLAINED`,
`LEDGER_ROW_WITHOUT_PRESENTED_RECEIPT`,
`BANK_ASSERTION_WITHOUT_PRESENTED_RECEIPT`, `CONTROL_DENY_WITHOUT_DISPATCH`,
`CONTROL_DENY_DISPATCHED`, `DISPATCH_CLAIM_WITHOUT_INSTRUCTION`,
`DISPATCH_CLAIM_WITHOUT_PRESENTED_RECEIPT`,
`PRESENTED_RECEIPT_WITHOUT_BANK_ASSERTION`,
`PRESENTED_RECEIPT_WITHOUT_INSTRUCTION`,
`ATTESTATION_NOT_PRESENTED`, `ATTESTATION_WITHOUT_RECEIPT`,
`PRESENTED_RECEIPT_NOT_COSIGNED`.

## Reading the sealed leaf list

The sealed slot publishes its full leaf list. Each leaf is either the SHA-256
of a receipt's raw signature or an external leaf derived from a control-check
digest. The verifier recomputes the RFC 6962 root from the raw leaf list,
compares it with the metadata claim, the commitment digest and the embedded
`.ots` root bytes, validates every inclusion proof, and counts:

- leaves explained by a presented artifact (receipt or control check);
- sealed leaves explained by no presented artifact.

A sealed leaf that no presented artifact explains is a coverage gap. The pack
cannot say what the absent payload contained, and no later offline step can;
only a reveal that matches the answer-key commitment can. The root is a
property of the hour and of the signature hashes; adding or removing a
presented artifact does not change it.

A presented artifact whose leaf is not in the sealed list is a mechanical
failure: the pack would be presenting evidence the clock never witnessed.

## Answer-key commitment and reveal

`answer_key.sha256` commits to the canonical JSON bytes of a private answer
key that holds the role map, the expected report facts and the SHA-256 of
every artifact held back from this pack. The key is not here. A reveal copies
this pack, adds only the artifacts named by the key after verifying the
commitment and every file hash, appends the corresponding manifest entries,
and then re-runs the verifier. Reveal explains gaps; it cannot change the
root, and it cannot explain an out-of-band assertion that never entered the
witnessed stream.

## OpenTimestamps

`clock_slot*.ots` bind the slot root to Bitcoin block `980627` through three
upgraded OpenTimestamps containers. Offline verification resolves each container
inside the pack root, then checks the container magic, format version, SHA-256
tag, exact detached 32-byte root field, and the listed byte count and SHA-256. A
root occurring only elsewhere in the container is not a match. A claimed external
timestamp with no container is incomplete, and an empty container list never
establishes an anchor-root match. The pack's offline verifier does not parse or
validate the timestamp path. Each container carries a
`BitcoinBlockHeaderAttestation(980627)`. The release gate for this pack accepts
`BitcoinBlockHeaderAttestation.verify_against_blockheader` against the real
block `980627` header as satisfying Bitcoin confirmation (amendment (a)); the
literal `ots verify` CLI command, which requires a local Bitcoin node, is an
equivalent alternative, e.g. `ots verify -d 4e6f3b134e662cca729bab24ace3e6f4a794263c164a917b2f44d4ac76fb051a clock_slot.ots`. This amendment is recorded in `RELEASE_GATE_AMENDMENT.md` in this repository.

## Epistemic boundary

- Bundled JWKS proves signature consistency, not the legal identity or custody
  of the signer.
- The CFO approver and the mandate authority are self-asserted.
- Control evaluation is performed by the synthetic scenario harness, not a
  shipped Metrecept payment governor.
- The bank statement is a synthetic external assertion, not independently
  authenticated bank evidence. Reconciliation proves consistency or
  inconsistency with presented evidence only; arbitrary edits to an otherwise
  unmatched row cannot be detected offline.
- A sealed leaf list can reveal unexplained coverage gaps; it cannot identify
  missing payload contents before later reveal.
- No offline pack can prove the absence of every out-of-band route around the
  witnessed pipe.
- No artifact proves inline prevention or kill-switch effectiveness.
- The offline verifier does not parse the OpenTimestamps timestamp path; it binds
  the slot root to a container carrying a `BitcoinBlockHeaderAttestation(980627)`
  but does not confirm Bitcoin. Confirm the block header with the standard
  OpenTimestamps client, not with exit `0`.
- Exit `0` is not a compliance grade, a safety judgement or an underwriting
  recommendation.

