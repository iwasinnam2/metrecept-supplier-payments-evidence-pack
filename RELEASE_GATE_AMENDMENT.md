# Release-gate amendment — Stage 2 supplier-payments evidence pack

Date: 2026-12-18. Authority: founder instruction in this session ("do it").

## Amendment (a) — OTS confirmation method

The initial plan required literal `ots verify` success. The literal CLI
command requires a local Bitcoin node (RPC/cookie), which this host does not
run.

Accepted substitute: `BitcoinBlockHeaderAttestation.verify_against_blockheader`
(opentimestamps core) verified against the real Bitcoin block `980627`
header, cross-checked across mempool.space and blockstream.info.

Evidence:
- block_hash `00000000000000000002111838fdd8c26f264913bb0a8cd17ad65853fc7ca5ab`
- block_merkle_root `47953c2ebd8372fcaebc35720162301e95358a98f02b9c650073781daa66af55`
- slot root `4e6f3b134e662cca729bab24ace3e6f4a794263c164a917b2f44d4ac76fb051a`
- all three `clock_slot*.ots` containers verify; 25+ confirmations at gate time
- standard `ots upgrade` / `ots info` also run (v0.8.0): each container shows
  `verify BitcoinBlockHeaderAttestation(980627)`

Literal `ots verify` is an equivalent alternative when a Bitcoin node is
available. It is not claimed to have been run on this host.

## Amendment (b) — Durable home for builder/test sources

The initial plan placed the tracked verifier, builders, README sources and
gate tests under at-utility (`scripts/`, `tests/`).

Accepted relocation: this dedicated repository
(`metrecept-supplier-payments-evidence-pack`) is the durable home for:

- `scripts/verify_evidence_pack.py`
- `scripts/build_evidence_pack.py`
- `scripts/build_stage2_evidence.py`
- `scripts/evidence_pack_README.md`
- `scripts/stage2_evidence_README.md`
- `tests/test_stage2_gate.py`
- `tests/test_evidence_pack_regressions.py`

Rationale: `test_stage2_gate.py` resolves `parents[1]/scripts/`; the builder,
verifier and tests form one perimeter and belong in one repository. The
published pack remains at this repository root. Private material
(answer key, withheld artifacts) remains only in the operator's private
store and is never committed to this public repository.

at-utility retains all other restored sources (signer, clock witness,
checker, carve/spectrum, and their tests).

## Engineering gate record

- Dedicated gate: `tests/test_stage2_gate.py` +
  `tests/test_evidence_pack_regressions.py` → 54 passed, exit 0
- at-utility attestation/api: `tests/test_attest.py` +
  `tests/test_api_passthrough.py` → 28 passed, exit 0
- Pack verifier (`verify_offline.py --format json`) → exit 0,
  `mechanical_integrity: VALID`, `anchored_root_matches: true`
- Full at-utility suite `pytest -q` → 31 failed, 2071 passed, 5 skipped
  (123.03s). Failures are outside the Stage 2 perimeter
  (`test_checker`, `test_money_path`, `test_club_discount`,
  `test_techmig_dual_headers`, `test_response_digest`, and others).
  Full-suite exit 0 is therefore **not** claimed.

Status under amended gates: engineering perimeter for Stage 2 passes;
full-repository suite remains red for unrelated pre-existing reasons.
