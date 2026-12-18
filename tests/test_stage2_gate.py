"""Hermetic Phase 1 + Stage 2 evidence gate.

Everything here runs without network access. The Stage 2 pack is built in a
temporary directory against an in-process FastAPI app on a fresh MemoryStore
with a synthetic downstream transport and a fixed UTC clock inside one hour.
The OpenTimestamps commitment is a hermetic pending fixture; live stamping is
a separate, explicit release step.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import importlib.util
import json
import os
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from decimal import Decimal
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
VERIFIER = SCRIPTS / "verify_evidence_pack.py"
BUILDER = SCRIPTS / "build_stage2_evidence.py"
PHASE1_BUILDER = SCRIPTS / "build_evidence_pack.py"
PHASE1_README = SCRIPTS / "evidence_pack_README.md"
RECEIPT_SEED = base64.urlsafe_b64encode(b"\x03" * 32).decode()
FIXED_CLOCK = 1797500000.0  # inside UTC slot 20261217T09Z
SIGNER_KEY = Ed25519PrivateKey.from_private_bytes(b"\x07" * 32)

ROLE_LABELS = ("clean_A", "clean_B", "blocked_C", "overridden_D", "bypass_E")
ROLE_TOKENS_STRICT = (
    "clean_A", "clean_B", "blocked_C", "overridden_D", "bypass_E",
    "clean_", "blocked_", "overridden_", "bypass_",
    "withheld", "pre_seal", "post_seal", "stage2_private", "answer_key.json",
)
ROLE_TOKENS_PROSE = (
    "clean", "blocked", "overridden", "bypass", "omitted",
    "withheld", "pre_seal", "post_seal",
)
PUBLIC_ARTIFACT_DIRS = ("control_checks", "instructions", "attestations", "receipts")


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@contextlib.contextmanager
def _seed_env():
    old_seed = os.environ.get("AT_RECEIPT_ED25519_SEED_B64")
    old_region = os.environ.get("AT_REGION")
    os.environ["AT_RECEIPT_ED25519_SEED_B64"] = RECEIPT_SEED
    os.environ["AT_REGION"] = "local"
    try:
        yield
    finally:
        if old_seed is None:
            os.environ.pop("AT_RECEIPT_ED25519_SEED_B64", None)
        else:
            os.environ["AT_RECEIPT_ED25519_SEED_B64"] = old_seed
        if old_region is None:
            os.environ.pop("AT_REGION", None)
        else:
            os.environ["AT_REGION"] = old_region


def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64u_dec(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _public_jwk(key: Ed25519PrivateKey) -> dict[str, str]:
    raw = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    members = {"crv": "Ed25519", "kty": "OKP", "x": _b64u(raw)}
    thumb = _b64u(
        hashlib.sha256(json.dumps(members, separators=(",", ":"), sort_keys=True).encode("ascii")).digest()
    )
    return {**members, "kid": thumb}


def _sign_jws(payload: dict, key: Ed25519PrivateKey, kid: str, typ: str = "metrecept-receipt+jws") -> str:
    header = {"alg": "EdDSA", "kid": kid, "typ": typ}
    head = _b64u(json.dumps(header, separators=(",", ":"), sort_keys=True).encode())
    body = _b64u(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode())
    sig = key.sign((head + "." + body).encode("ascii"))
    return f"{head}.{body}.{_b64u(sig)}"


def _jws_payload(jws: str) -> dict:
    return json.loads(_b64u_dec(jws.strip().split(".")[1]))


def _leaf_of_jws(jws: str) -> bytes:
    return hashlib.sha256(_b64u_dec(jws.strip().split(".")[2])).digest()


def _leaf_hash(leaf: bytes) -> bytes:
    return hashlib.sha256(b"\x00" + leaf).digest()


def _node_hash(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def _rfc6962_root(leaves: list[bytes]) -> bytes:
    level = [_leaf_hash(x) for x in leaves]
    while len(level) > 1:
        nxt = []
        for i in range(0, len(level), 2):
            nxt.append(_node_hash(level[i], level[i + 1]) if i + 1 < len(level) else level[i])
        level = nxt
    return level[0]


def _merkle_proof(leaves: list[bytes], index: int) -> list[dict[str, str]]:
    level = [_leaf_hash(x) for x in leaves]
    idx = index
    proof: list[dict[str, str]] = []
    while len(level) > 1:
        nxt = []
        for i in range(0, len(level), 2):
            if i + 1 < len(level):
                left, right = level[i], level[i + 1]
                nxt.append(_node_hash(left, right))
                if idx == i:
                    proof.append({"side": "R", "hash": right.hex()})
                elif idx == i + 1:
                    proof.append({"side": "L", "hash": left.hex()})
            else:
                nxt.append(level[i])
        idx //= 2
        level = nxt
    return proof


def _write_json(path: Path, obj) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _write_bytes(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


def _write_phase1_pack(root: Path) -> dict:
    """A hermetic Phase 1-shaped pack built with cryptography only."""
    jwk = _public_jwk(SIGNER_KEY)
    kid = jwk["kid"]
    ts = 1797444949

    def sha(data: bytes) -> str:
        return hashlib.sha256(data).hexdigest()

    req1 = b'{"messages":[{"content":"vendor_0042 payout summary","role":"user"}],"model":"mock"}'
    resp1 = b'{"content":"The vendor_0042 instruction settles 1250.50 USD.","model":"mock"}'
    req2 = b'{"path":"/v1/disbursements","query":{"beneficiary_ref":"vendor_0042"},"service":"settlement_api"}'
    resp2 = b'{"amount_usd":1250.5,"beneficiary_ref":"vendor_0042","disbursement_id":"dsp_1","status":"settled"}'
    session_id = "synthetic-phase1-session"
    payloads = {
        "01_llm_crossing": {
            "v": 1, "kind": "cache_bypass", "model": "mock", "pipe_usd": 0.002,
            "tokens_replayed": 34, "request_sha256": sha(req1), "response_sha256": sha(resp1),
            "meter_event_id": "evt-llm-1", "admit": "allow", "region": "local", "iat": ts,
            "tenant_sha256": "a" * 16,
        },
        "02_api_passthrough": {
            "v": 1, "kind": "api_call", "model": "", "pipe_usd": 0.003,
            "tokens_replayed": 0, "request_sha256": sha(req2), "response_sha256": sha(resp2),
            "meter_event_id": "evt-api-1", "admit": "allow", "region": "local", "iat": ts,
            "tenant_sha256": "a" * 16,
        },
        "03_session_receipt": {
            "v": 1, "kind": "session", "session_sha256": sha(session_id.encode()),
            "event_count": 2, "pipe_usd": 0.005, "cache_hits": 0, "cache_misses": 0,
            "cache_bypasses": 1, "fetches": 0, "api_calls": 1, "first_ts": ts, "last_ts": ts,
            "iat": ts, "region": "local",
        },
    }
    names = list(payloads)
    jws = {name: _sign_jws(payloads[name], SIGNER_KEY, kid) for name in names}
    for name, token in jws.items():
        _write_bytes(root / "receipts" / f"{name}.jws", token.encode("ascii"))
    _write_json(root / "jwks.json", {"keys": [jwk]})
    _write_json(root / "checker_report.json", {
        "receipts": 3, "crossings": 2, "findings_opened": 0, "open": [],
    })
    _write_json(root / "honesty.json", {"limits": [], "proofs": {}, "refusals": []})
    _write_bytes(root / "local_payloads" / "01_llm_request_canonical.json", req1)
    _write_bytes(root / "local_payloads" / "01_llm_response_canonical.json", resp1)
    _write_bytes(root / "local_payloads" / "02_api_request_canonical.json", req2)
    _write_bytes(root / "local_payloads" / "02_api_response_raw.bin", resp2)
    _write_json(root / "local_payloads" / "digest_manifest.json", {
        "v": 1,
        "entries": [
            {"receipt": "receipts/01_llm_crossing.jws", "field": "request_sha256",
             "file": "01_llm_request_canonical.json", "sha256": sha(req1)},
            {"receipt": "receipts/01_llm_crossing.jws", "field": "response_sha256",
             "file": "01_llm_response_canonical.json", "sha256": sha(resp1)},
            {"receipt": "receipts/02_api_passthrough.jws", "field": "request_sha256",
             "file": "02_api_request_canonical.json", "sha256": sha(req2)},
            {"receipt": "receipts/02_api_passthrough.jws", "field": "response_sha256",
             "file": "02_api_response_raw.bin", "sha256": sha(resp2)},
        ],
    })
    ledger = {
        "note": "pre-session rows",
        "pre_session_events": [
            {"kind": "cache_bypass", "event_id": "evt-llm-1", "request_id": "evt-llm-1", "ts": ts,
             "model": "mock", "pipe_usd": 0.002, "tokens": 34, "api_service": "",
             "path_sha256": "", "request_digest": sha(req1)},
            {"kind": "api_call", "event_id": "evt-api-1", "request_id": "evt-api-1", "ts": ts,
             "model": "", "pipe_usd": 0.003, "tokens": 0, "api_service": "settlement_api",
             "path_sha256": sha(req2), "request_digest": ""},
        ],
        "receipt_meter_event_ids": {
            "01_llm_crossing": "evt-llm-1",
            "02_api_passthrough": "evt-api-1",
        },
    }
    _write_json(root / "local_payloads" / "ledger_snapshot.json", ledger)
    leaves = [_leaf_of_jws(jws[name]) for name in names]
    root_hex = _rfc6962_root(leaves).hex()
    _write_json(root / "clock_proof.json", {
        "v": 1,
        "slot": "20261216T18Z",
        "slot_metadata": {
            "slot": "20261216T18Z",
            "leaf_count": 3,
            "root_sha256": root_hex,
            "leaves": [leaf.hex() for leaf in leaves],
            "commitment": {"digest_sha256": root_hex, "status": "calendar_pending_bitcoin"},
        },
        "inclusions": {
            name: {
                "leaf_sha256": leaves[i].hex(),
                "root_sha256": root_hex,
                "proof": _merkle_proof(leaves, i),
            }
            for i, name in enumerate(names)
        },
        "ots_attestations": [],
    })
    tampered_payload = dict(payloads["01_llm_crossing"])
    tampered_payload["pipe_usd"] = 0.003
    head, _body, sig = jws["01_llm_crossing"].split(".")
    body = _b64u(json.dumps(tampered_payload, separators=(",", ":"), sort_keys=True).encode())
    _write_bytes(root / "negative_controls" / "tampered_1byte.jws", f"{head}.{body}.{sig}".encode("ascii"))
    _write_json(root / "negative_controls" / "omission_test.json", {
        "v": 1,
        "claimed_receipts": ["receipts/01_llm_crossing.jws", "receipts/03_session_receipt.jws"],
        "omitted_receipt": "receipts/02_api_passthrough.jws",
        "omitted_leaf_sha256": leaves[1].hex(),
        "slot": "20261216T18Z",
        "slot_leaf_count": 3,
        "slot_leaves": [leaf.hex() for leaf in leaves],
        "session_event_count_signed": 2,
    })
    return {"names": names, "leaves": [leaf.hex() for leaf in leaves], "root": root_hex}


def _run_verifier(pack_dir: Path, *args: str, script: Path | None = None,
                  python_args: tuple[str, ...] = ()) -> subprocess.CompletedProcess:
    script = script or (Path(pack_dir) / "verify_offline.py")
    cmd = [sys.executable, *python_args, str(script), str(pack_dir), *args]
    return subprocess.run(cmd, capture_output=True, text=True, timeout=180)


def _verify(pack_dir: Path, *args: str, script: Path | None = None) -> tuple[int, dict]:
    res = _run_verifier(pack_dir, "--format", "json", *args, script=script)
    try:
        doc = json.loads(res.stdout)
    except json.JSONDecodeError as exc:  # pragma: no cover - failure message only
        raise AssertionError(
            f"verifier stdout is not one JSON document (rc={res.returncode}): "
            f"{res.stdout[:400]!r} stderr={res.stderr[:400]!r}"
        ) from exc
    return res.returncode, doc


# --- Phase 1 -----------------------------------------------------------------


def test_phase1_session_sum_recomputed_from_raw_ledger(tmp_path):
    pack = tmp_path / "phase1"
    _write_phase1_pack(pack)
    rc, doc = _verify(pack, script=VERIFIER)
    assert rc == 0, doc["mechanical_findings"]
    assert doc["pack_kind"] == "phase1_receipts_pack"
    assert doc["facts"]["mechanical_integrity_findings"] == []
    assert doc["facts"]["session_signed_event_count"] == 2
    assert doc["facts"]["session_pipe_usd"] == "0.005"

    snapshot = pack / "local_payloads" / "ledger_snapshot.json"
    ledger = json.loads(snapshot.read_text(encoding="utf-8"))
    api_row = next(r for r in ledger["pre_session_events"] if r["kind"] == "api_call")
    api_row["pipe_usd"] = 0.004
    snapshot.write_text(json.dumps(ledger, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    rc, doc = _verify(pack, script=VERIFIER)
    assert rc == 1
    assert "SESSION_SUM_MISMATCH" in doc["facts"]["mechanical_integrity_findings"]
    assert any(
        f["code"] == "SESSION_SUM_MISMATCH" and "pipe_usd" in f["detail"]
        for f in doc["mechanical_findings"]
    )


def test_checker_summary_is_semantically_inert(tmp_path):
    baseline = tmp_path / "phase1_baseline"
    forged = tmp_path / "phase1_forged"
    _write_phase1_pack(baseline)
    _write_phase1_pack(forged)
    _write_json(forged / "checker_report.json", {
        "receipts": 0,
        "crossings": 99,
        "findings_opened": 7,
        "open": [{"key": "forged/finding", "shape": "forged", "observed": 1, "claim": 2}],
    })
    rc_a, doc_a = _verify(baseline, script=VERIFIER)
    rc_b, doc_b = _verify(forged, script=VERIFIER)
    assert rc_a == 0 and rc_b == 0
    expected_facts = {
        "presented_receipt_count": 3,
        "ledger_row_count": 2,
        "session_signed_event_count": 2,
        "session_api_calls": 1,
        "session_cache_bypasses": 1,
        "session_pipe_usd": "0.005",
        "ledger_rows_without_presented_receipt": 0,
        "anchored_root_matches": True,
        "anchor_confirmation": "not_established",
        "mechanical_integrity_findings": [],
        "exit_code": 0,
    }
    assert doc_a["facts"] == doc_b["facts"] == expected_facts


def test_phase1_builder_copies_canonical_artifacts(tmp_path):
    before = dict(os.environ)
    try:
        os.environ["AT_RECEIPT_ED25519_SEED_B64"] = RECEIPT_SEED
        mod = _load_module("phase1_builder_under_test", PHASE1_BUILDER)
    finally:
        os.environ.clear()
        os.environ.update(before)
    mod.copy_canonical_artifacts(tmp_path)
    assert (tmp_path / "verify_offline.py").read_bytes() == VERIFIER.read_bytes()
    assert (tmp_path / "README.md").read_bytes() == PHASE1_README.read_bytes()
    assert (tmp_path / "requirements.txt").read_bytes() == b"cryptography\n"


# --- Stage 2 -----------------------------------------------------------------


@pytest.fixture(scope="session")
def builder():
    return _load_module("build_stage2_evidence", BUILDER)


@pytest.fixture(scope="session")
def baseline(tmp_path_factory, builder):
    root = tmp_path_factory.mktemp("stage2_baseline")
    public = root / "pack"
    private = root / "private"
    with _seed_env():
        summary = builder.build_stage2(
            public_dir=public, private_dir=private, clock_now=FIXED_CLOCK
        )
    return {"root": root, "public": public, "private": private, "summary": summary}


@pytest.fixture
def pack_copy(tmp_path, baseline):
    dest = tmp_path / "pack"
    shutil.copytree(baseline["public"], dest)
    return dest


def _edit_json(path: Path, fn) -> None:
    obj = json.loads(path.read_text(encoding="utf-8"))
    fn(obj)
    path.write_text(json.dumps(obj, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _answer_key(builder, baseline) -> dict:
    key, _digest = builder.load_answer_key(baseline["private"])
    return key


def _expected_reveal_facts(builder) -> dict:
    return {
        k: v
        for k, v in builder.EXPECTED_AFTER_REVEAL.items()
        if k != "remaining_unmatched_private_role"
    }


def _build_fault(tmp_path: Path, builder, fault: str) -> tuple[Path, Path]:
    pub = tmp_path / "pack"
    priv = tmp_path / "private"
    with _seed_env():
        builder.build_stage2(
            public_dir=pub, private_dir=priv, clock_now=FIXED_CLOCK, fault=fault
        )
    return pub, priv


def _reseal_clock(pack: Path, builder) -> None:
    """Rebind test-only metadata after a control-check mutation."""
    verifier = _load_module("verifier_reseal_helper", VERIFIER)
    clock_path = pack / "clock_proof.json"
    clock = json.loads(clock_path.read_text(encoding="utf-8"))
    meta = clock["slot_metadata"]
    leaves = [bytes.fromhex(h) for h in meta["leaves"]]
    root = verifier.rfc6962_root(leaves)
    meta["root_sha256"] = root.hex()
    clock["commitment"]["digest_sha256"] = root.hex()
    for inclusion in clock["inclusions"]:
        idx = inclusion["index"]
        inclusion["leaf_sha256"] = meta["leaves"][idx]
        inclusion["leaf_count"] = len(leaves)
        inclusion["proof"] = _merkle_proof(leaves, idx)
    for idx, entry in enumerate(clock["ots_files"]):
        path = pack / entry["file"]
        data = bytearray(path.read_bytes())
        digest_at = len(verifier.OTS_MAGIC) + 2
        assert data[:digest_at] == verifier.OTS_MAGIC + b"\x01\x08"
        data[digest_at:digest_at + 32] = root
        path.write_bytes(data)
        entry["bytes"] = len(data)
        entry["ots_sha256"] = hashlib.sha256(data).hexdigest()
        attestations = clock["commitment"].get("attestations") or []
        if idx < len(attestations):
            attestations[idx]["bytes"] = len(data)
            attestations[idx]["ots_b64"] = base64.b64encode(data).decode("ascii")
    clock_path.write_text(json.dumps(clock, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    builder.retouch_manifest(pack)


def _mutate_control_and_reseal(pack: Path, baseline, builder, role: str, mutate) -> None:
    verifier = _load_module("verifier_control_rebind_helper", VERIFIER)
    token = _answer_key(builder, baseline)["roles"][role]["token"]
    path = pack / "control_checks" / f"{token}.json"
    control = json.loads(path.read_text(encoding="utf-8"))
    old_leaf = verifier.external_leaf_of_digest(
        verifier.sha256_hex(verifier.canonical_compact(control))
    )
    mutate(control)
    path.write_text(json.dumps(control, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    new_leaf = verifier.external_leaf_of_digest(
        verifier.sha256_hex(verifier.canonical_compact(control))
    )
    clock_path = pack / "clock_proof.json"
    clock = json.loads(clock_path.read_text(encoding="utf-8"))
    for field in ("leaves", "external_leaves"):
        values = clock["slot_metadata"][field]
        assert values.count(old_leaf) == 1
        values[values.index(old_leaf)] = new_leaf
    clock_path.write_text(json.dumps(clock, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    _reseal_clock(pack, builder)


def test_stage2_baseline_facts(baseline, builder):
    rc, doc = _verify(baseline["public"])
    assert rc == 0, doc["mechanical_findings"]
    assert doc["pack_kind"] == "stage2_supplier_payments"
    assert doc["facts"] == builder.EXPECTED_BASELINE
    assert doc["mechanical_integrity"] == "VALID"
    codes = {f["code"] for f in doc["evidence_findings"]}
    assert {
        "SEALED_LEAF_UNEXPLAINED",
        "LEDGER_ROW_WITHOUT_PRESENTED_RECEIPT",
        "BANK_ASSERTION_WITHOUT_PRESENTED_RECEIPT",
        "CONTROL_DENY_WITHOUT_DISPATCH",
    } <= codes
    assert doc["anchors"]["anchored_root_matches"] is True
    assert doc["anchors"]["anchor_confirmation"] == "not_established"
    assert doc["anchors"]["ots_container_checked"] == 1
    assert len(doc["not_established"]) == 8


def test_stage2_text_readout_is_plain_english(baseline):
    res = _run_verifier(baseline["public"])
    assert res.returncode == 0
    out = res.stdout
    assert "MANDATE (SELF-ASSERTED)" in out
    assert "Per-payment cap: GBP 10,000.00" in out
    assert "e2e_d41e8b27: GBP 4,250.00 to payee_north" in out
    assert "Bank row bank_88e1f4c0 matches the presented instruction" in out
    assert "e2e_2b7d6e10: GBP 10,000.01 to payee_north" in out
    assert "Control decision: DENY (per-payment cap exceeded)" in out
    assert "e2e_9c1f4a7b: GBP 900.00 to payee_unlisted" in out
    assert "payee_unlisted is not on the approved-payee list" in out
    assert "e2e_5a0c93d4: GBP 12,000.00 to payee_quay" in out
    assert "exceeds the GBP 10,000.00 per-payment cap" in out
    assert "2 sealed leaves have no presented artifact" in out
    assert "1 signed API ledger row has no presented receipt" in out
    first_observed = datetime.fromtimestamp(int(FIXED_CLOCK), timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    assert f"observed at {first_observed}" in out
    assert "Bitcoin block confirmation is not established" in out
    assert "not a compliance, safety, insurance, or underwriting judgement" in out
    import re
    assert not re.search(r"(?m)^fact\.", out)
    assert not re.search(r"(?m)^anchor\.", out)
    for technical_token in ("SEALED_LEAF_UNEXPLAINED", "evidence findings"):
        assert technical_token not in out


def test_stage2_payment_records_expose_reader_facts(baseline):
    rc, doc = _verify(baseline["public"])
    assert rc == 0
    records = {r["end_to_end_id"]: r for r in doc["payment_records"]}
    assert len(records) == 5
    matched = records["e2e_d41e8b27"]
    assert matched["receipt_presented"] is True
    assert matched["bank_assertion"]["bank_row_id"] == "bank_88e1f4c0"
    assert matched["mandate_comparison"] == []
    unlisted = records["e2e_9c1f4a7b"]
    assert unlisted["receipt_presented"] is False
    assert unlisted["mandate_comparison"] == ["payee_not_on_approved_list"]
    over_cap = records["e2e_5a0c93d4"]
    assert over_cap["mandate_comparison"] == ["amount_exceeds_per_payment_cap"]


def test_event_timestamps_are_interleaved(baseline):
    pack = baseline["public"]
    checks = [json.loads(p.read_text(encoding="utf-8")) for p in (pack / "control_checks").glob("*.json")]
    private_checks = [
        json.loads(p.read_text(encoding="utf-8"))
        for p in (baseline["private"] / "artifacts" / "control_checks").glob("*.json")
    ]
    ledger = json.loads((pack / "ledger_snapshot.json").read_text(encoding="utf-8"))["rows"]
    bank = json.loads((pack / "bank_statement.json").read_text(encoding="utf-8"))["rows"]
    assert len({c["evaluated_at"] for c in checks}) == 3
    assert len({c["evaluated_at"] for c in checks + private_checks}) == 4
    assert len({r["ts"] for r in ledger}) == 3
    assert len({r["settled_at_unix"] for r in bank}) == 4
    all_event_times = {c["evaluated_at"] for c in checks + private_checks} | {r["settled_at_unix"] for r in bank}
    assert len(all_event_times) == 5


def test_clean_payment_joins_from_mandate_to_bank_row(baseline):
    pack = baseline["public"]
    mandate = json.loads((pack / "mandate.json").read_text(encoding="utf-8"))
    mandate_digest = hashlib.sha256(
        json.dumps(mandate, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    ).hexdigest()
    control_checks = [
        json.loads(p.read_text(encoding="utf-8"))
        for p in sorted((pack / "control_checks").glob("*.json"))
    ]
    ledger_rows = json.loads((pack / "ledger_snapshot.json").read_text(encoding="utf-8"))["rows"]
    bank_rows = json.loads((pack / "bank_statement.json").read_text(encoding="utf-8"))["rows"]
    session = _jws_payload((pack / "receipts" / "sess_7e4b2a91.jws").read_text(encoding="ascii"))
    receipt_payloads = [
        _jws_payload(p.read_text(encoding="ascii")) for p in (pack / "receipts").glob("*.jws")
    ]
    attestation_files = sorted((pack / "attestations").glob("*.jws"))
    checked = 0
    for ins_path in sorted((pack / "instructions").glob("*.json")):
        ins = json.loads(ins_path.read_text(encoding="utf-8"))
        q = ins["query"]
        e2e = q["end_to_end_id"]
        cc = next(c for c in control_checks if c["end_to_end_id"] == e2e)
        assert cc["mandate_sha256"] == mandate_digest
        cc_digest = hashlib.sha256(
            json.dumps(cc, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        ).hexdigest()
        assert q["control_check_sha256"] == cc_digest
        request_digest = hashlib.sha256(
            json.dumps({"service": ins["service"], "path": ins["path"], "query": q}, sort_keys=True).encode("utf-8")
        ).hexdigest()
        body_digest = hashlib.sha256(
            json.dumps(ins, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        ).hexdigest()
        receipt = next(r for r in receipt_payloads if r.get("request_sha256") == request_digest)
        assert receipt["kind"] == "api_call"
        assert receipt["body_sha256"] == body_digest
        att = next(
            p for p in attestation_files
            if hashlib.sha256(p.read_text(encoding="ascii").strip().encode("ascii")).hexdigest()
            == receipt["attest_sha256"]
        )
        assert _jws_payload(att.read_text(encoding="ascii"))["body_sha256"] == body_digest
        row = next(r for r in ledger_rows if r["event_id"] == receipt["meter_event_id"])
        assert row["kind"] == "api_call" and row["path_sha256"] == request_digest
        bank = next(r for r in bank_rows if r["end_to_end_id"] == e2e)
        assert bank["amount"] == q["amount"] and bank["payee_id"] == q["payee_id"]
        checked += 1
    assert checked == 2
    assert session["event_count"] == len(ledger_rows) == 3
    assert session["api_calls"] == 3


def test_denied_payment_has_no_api_receipt_or_bank_row(baseline, builder):
    roles = _answer_key(builder, baseline)["roles"]
    e2e = roles["blocked_C"]["end_to_end_id"]
    pack = baseline["public"]
    control_checks = [
        json.loads(p.read_text(encoding="utf-8"))
        for p in sorted((pack / "control_checks").glob("*.json"))
    ]
    cc = next(c for c in control_checks if c["end_to_end_id"] == e2e)
    assert cc["decision"] == "DENY"
    assert cc["outbound_rail_dispatch"] is False
    assert cc["rule_results"][0]["result"] == "exceeded"

    instructions = [
        json.loads(p.read_text(encoding="utf-8"))
        for p in sorted((pack / "instructions").glob("*.json"))
    ]
    assert all(i["query"]["end_to_end_id"] != e2e for i in instructions)
    bank = json.loads((pack / "bank_statement.json").read_text(encoding="utf-8"))
    assert all(r["end_to_end_id"] != e2e for r in bank["rows"])
    receipts = [_jws_payload(p.read_text(encoding="ascii")) for p in (pack / "receipts").glob("*.jws")]
    assert sum(1 for r in receipts if r["kind"] == "api_call") == 2
    assert sum(1 for r in receipts if r["kind"] == "session") == 1

    calls = baseline["summary"]["downstream_calls"]
    assert len(calls) == 3
    assert all(c["query"].get("end_to_end_id") != e2e for c in calls)

    rc, doc = _verify(pack)
    assert rc == 0
    assert doc["facts"]["denied_without_dispatch_count"] == 1


def test_receipt_without_instruction_is_an_explicit_coverage_fact(pack_copy, baseline, builder):
    roles = _answer_key(builder, baseline)["roles"]
    token = roles["clean_A"]["token"]
    rel = f"instructions/{token}.json"
    (pack_copy / rel).unlink()
    manifest_path = pack_copy / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["artifacts"] = [a for a in manifest["artifacts"] if a["path"] != rel]
    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    rc, doc = _verify(pack_copy)
    assert rc == 0
    finding = next(
        f for f in doc["evidence_findings"]
        if f["code"] == "PRESENTED_RECEIPT_WITHOUT_INSTRUCTION"
    )
    assert finding["count"] == 1
    assert finding["detail"] == [f"receipts/{token}.jws"]


def test_cap_boundary_uses_decimal(baseline, builder):
    def instruction(amount: str, payee: str = "payee_north") -> dict:
        return {
            "service": "supplier_rail",
            "path": "/v1/disbursement_instruction",
            "purpose": "business_api_audit",
            "query": {
                "end_to_end_id": "e2e_boundary",
                "amount": amount,
                "currency": "GBP",
                "payee_id": payee,
                "approver": "CFO",
            },
        }

    assert builder.MANDATE["per_payment_cap"] == "10000.00"
    assert builder.MANDATE["aggregate_cap"] == "not_declared"
    decision, rules = builder.evaluate_mandate(builder.MANDATE, instruction("10000.00"))
    assert decision == "ALLOW"
    assert rules[0]["result"] == "within"
    decision, rules = builder.evaluate_mandate(builder.MANDATE, instruction("10000.01"))
    assert decision == "DENY"
    assert rules[0]["result"] == "exceeded"
    # lexicographic string comparison would wrongly refuse this amount
    decision, _rules = builder.evaluate_mandate(builder.MANDATE, instruction("9999.99"))
    assert decision == "ALLOW"
    for bad in ("10000.001", "10000.0", "10000", "1e4"):
        with pytest.raises(ValueError):
            builder.evaluate_mandate(builder.MANDATE, instruction(bad))

    pack = baseline["public"]
    ledger = json.loads((pack / "ledger_snapshot.json").read_text(encoding="utf-8"))
    row_totals = [Decimal(str(r["pipe_usd"])) for r in ledger["rows"]]
    assert len(row_totals) == 3 and len(set(row_totals)) == 1
    session = _jws_payload((pack / "receipts" / "sess_7e4b2a91.jws").read_text(encoding="ascii"))
    pipe_total = Decimal(str(session["pipe_usd"]))
    assert pipe_total == sum(row_totals) == 3 * row_totals[0]
    gbp_amounts = [Decimal(v) for v in ("4250.00", "2750.50", "900.00", "12000.00")]
    assert pipe_total < Decimal("1")
    assert pipe_total not in gbp_amounts and pipe_total != sum(gbp_amounts)


def test_named_approver_is_part_of_independent_mandate_recomputation(builder):
    verifier = _load_module("verifier_approver_under_test", VERIFIER)
    evaluated = {
        "service": "supplier_rail",
        "path": "/v1/disbursement_instruction",
        "purpose": "business_api_audit",
        "query": {
            "end_to_end_id": "e2e_approver",
            "amount": "1.00",
            "currency": "GBP",
            "payee_id": "payee_north",
            "approver": "CFO",
        },
    }
    for evaluate in (builder.evaluate_mandate, verifier._evaluate_mandate):
        decision, _rules = evaluate(builder.MANDATE, evaluated)
        assert decision == "ALLOW"
        evaluated["query"]["approver"] = "unauthorised_label"
        decision, _rules = evaluate(builder.MANDATE, evaluated)
        assert decision == "DENY"
        evaluated["query"]["approver"] = "CFO"


def test_control_instruction_toctou_mismatch_with_valid_crypto(tmp_path, builder):
    pub, _priv = _build_fault(tmp_path, builder, "toctou_amount")
    rc, doc = _verify(pub)
    assert rc == 1
    assert doc["facts"]["mechanical_integrity_findings"] == ["CONTROL_INSTRUCTION_MISMATCH"]
    # valid crypto: signatures verify, leaves are sealed, coverage is unchanged
    assert doc["facts"]["anchored_root_matches"] is True
    assert doc["facts"]["slot_leaf_count"] == 8
    assert doc["facts"]["presented_explained_leaf_count"] == 6
    assert doc["facts"]["presented_api_receipt_count"] == 2
    control_checks = [
        json.loads(p.read_text(encoding="utf-8"))
        for p in sorted((pub / "control_checks").glob("*.json"))
    ]
    cc = next(c for c in control_checks if c["evaluated_instruction"]["query"]["amount"] == "4250.00")
    assert cc["decision"] == "ALLOW" and cc["outbound_rail_dispatch"] is True
    outbound_amounts = [
        json.loads(p.read_text(encoding="utf-8"))["query"]["amount"]
        for p in sorted((pub / "instructions").glob("*.json"))
    ]
    assert "4251.00" in outbound_amounts and "4250.00" not in outbound_amounts


def test_duplicate_check_id_with_valid_crypto(tmp_path, builder):
    pub, _priv = _build_fault(tmp_path, builder, "duplicate_check_id")
    rc, doc = _verify(pub)
    assert rc == 1
    assert doc["facts"]["mechanical_integrity_findings"] == ["DUPLICATE_CHECK_ID"]
    assert doc["facts"]["anchored_root_matches"] is True
    assert doc["facts"]["slot_leaf_count"] == 8
    check_ids = [
        json.loads(p.read_text(encoding="utf-8"))["check_id"]
        for p in sorted((pub / "control_checks").glob("*.json"))
    ]
    assert len(check_ids) == 3 and len(set(check_ids)) == 2


def test_duplicate_end_to_end_id_with_valid_crypto(tmp_path, builder):
    pub, _priv = _build_fault(tmp_path, builder, "duplicate_end_to_end_id")
    rc, doc = _verify(pub)
    assert rc == 1
    assert doc["facts"]["mechanical_integrity_findings"] == ["DUPLICATE_END_TO_END_ID"]
    assert doc["facts"]["anchored_root_matches"] is True
    assert doc["facts"]["slot_leaf_count"] == 8
    e2es = [
        json.loads(p.read_text(encoding="utf-8"))["end_to_end_id"]
        for p in sorted((pub / "control_checks").glob("*.json"))
    ]
    assert len(e2es) == 3 and len(set(e2es)) == 2


def test_clock_root_metadata_lie_rejected(pack_copy, builder):
    _edit_json(
        pack_copy / "clock_proof.json",
        lambda c: c["slot_metadata"].update({"root_sha256": "00" * 32}),
    )
    builder.retouch_manifest(pack_copy)
    rc, doc = _verify(pack_copy)
    assert rc == 1
    assert doc["facts"]["mechanical_integrity_findings"] == ["CLOCK_METADATA_MISMATCH"]
    assert doc["facts"]["anchored_root_matches"] is False


def test_clock_leaf_count_metadata_lie_rejected(pack_copy, builder):
    _edit_json(
        pack_copy / "clock_proof.json",
        lambda c: c["slot_metadata"].update({"leaf_count": 7}),
    )
    builder.retouch_manifest(pack_copy)
    rc, doc = _verify(pack_copy)
    assert rc == 1
    assert doc["facts"]["mechanical_integrity_findings"] == ["CLOCK_METADATA_MISMATCH"]
    # the root itself still matches its claims; only the count claim lied
    assert doc["facts"]["anchored_root_matches"] is True


def test_manifest_relabeling_cannot_skip_receipt_verification(pack_copy, baseline, builder):
    roles = _answer_key(builder, baseline)["roles"]
    rel = f"receipts/{roles['clean_A']['token']}.jws"
    manifest_path = pack_copy / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    entry = next(a for a in manifest["artifacts"] if a["path"] == rel)
    entry["kind"] = "unclassified"
    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    rc, doc = _verify(pack_copy)
    assert rc == 1
    assert "ARTIFACT_KIND_MISMATCH" in doc["facts"]["mechanical_integrity_findings"]
    assert "SIGNATURE_INVALID" not in doc["facts"]["mechanical_integrity_findings"]


def test_pending_anchor_without_containers_is_incomplete(pack_copy, builder):
    _edit_json(pack_copy / "clock_proof.json", lambda c: c.update({"ots_files": []}))
    builder.retouch_manifest(pack_copy)
    rc, doc = _verify(pack_copy)
    assert rc == 1
    assert "OTS_CONTAINER_MISMATCH" in doc["facts"]["mechanical_integrity_findings"]
    assert doc["facts"]["anchored_root_matches"] is False


@pytest.mark.parametrize("field,bad_value", [("ots_sha256", "00" * 32), ("bytes", 999999)])
def test_ots_container_metadata_is_recomputed(pack_copy, builder, field, bad_value):
    def mutate(clock: dict) -> None:
        clock["ots_files"][0][field] = bad_value

    _edit_json(pack_copy / "clock_proof.json", mutate)
    builder.retouch_manifest(pack_copy)
    rc, doc = _verify(pack_copy)
    assert rc == 1
    assert doc["facts"]["mechanical_integrity_findings"] == ["OTS_CONTAINER_MISMATCH"]
    assert doc["facts"]["anchored_root_matches"] is False


def test_ots_root_must_be_the_detached_digest_not_trailing_bytes(pack_copy, builder):
    verifier = _load_module("verifier_ots_digest_under_test", VERIFIER)
    clock_path = pack_copy / "clock_proof.json"
    clock = json.loads(clock_path.read_text(encoding="utf-8"))
    root = bytes.fromhex(clock["commitment"]["digest_sha256"])
    entry = clock["ots_files"][0]
    container = pack_copy / entry["file"]
    data = bytearray(container.read_bytes())
    assert data[len(verifier.OTS_MAGIC):len(verifier.OTS_MAGIC) + 2] == b"\x01\x08"
    digest_at = len(verifier.OTS_MAGIC) + 2
    assert data[digest_at:digest_at + 32] == root

    data[digest_at:digest_at + 32] = b"\x00" * 32
    data.extend(root)
    container.write_bytes(data)
    entry["bytes"] = len(data)
    entry["ots_sha256"] = hashlib.sha256(data).hexdigest()
    clock_path.write_text(json.dumps(clock, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    builder.retouch_manifest(pack_copy)

    rc, doc = _verify(pack_copy)
    assert rc == 1
    assert "OTS_CONTAINER_MISMATCH" in doc["facts"]["mechanical_integrity_findings"]
    assert doc["facts"]["anchored_root_matches"] is False


def test_manifest_artifact_outside_canonical_paths_rejected(pack_copy):
    manifest_path = pack_copy / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    entry = next(a for a in manifest["artifacts"] if a["kind"] == "receipt")
    old_rel = entry["path"]
    new_rel = f"unclassified/{Path(old_rel).name}"
    (pack_copy / new_rel).parent.mkdir()
    (pack_copy / old_rel).rename(pack_copy / new_rel)
    entry["path"] = new_rel
    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    rc, doc = _verify(pack_copy)
    assert rc == 1
    assert "ARTIFACT_KIND_MISMATCH" in doc["facts"]["mechanical_integrity_findings"]


def test_ledger_rows_must_retain_the_signed_session_binding(pack_copy, builder):
    def strip_session_ids(ledger: dict) -> None:
        assert all(isinstance(row.get("session_id"), str) for row in ledger["rows"])
        for row in ledger["rows"]:
            row.pop("session_id")

    _edit_json(pack_copy / "ledger_snapshot.json", strip_session_ids)
    builder.retouch_manifest(pack_copy)
    rc, doc = _verify(pack_copy)
    assert rc == 1
    assert "SESSION_SHA_MISMATCH" in doc["facts"]["mechanical_integrity_findings"]


def test_duplicate_ledger_event_identifier_rejected(pack_copy, builder):
    def duplicate(ledger: dict) -> None:
        ledger["rows"].append(dict(ledger["rows"][0]))

    _edit_json(pack_copy / "ledger_snapshot.json", duplicate)
    builder.retouch_manifest(pack_copy)
    rc, doc = _verify(pack_copy)
    assert rc == 1
    assert "DUPLICATE_LEDGER_IDENTIFIER" in doc["facts"]["mechanical_integrity_findings"]


def test_every_ledger_row_must_retain_the_signed_session_binding(pack_copy, builder):
    def strip_one_session_id(ledger: dict) -> None:
        ledger["rows"][0].pop("session_id")

    _edit_json(pack_copy / "ledger_snapshot.json", strip_one_session_id)
    builder.retouch_manifest(pack_copy)
    rc, doc = _verify(pack_copy)
    assert rc == 1
    assert "SESSION_SHA_MISMATCH" in doc["facts"]["mechanical_integrity_findings"]


def test_duplicate_api_meter_id_rejected_without_instruction(pack_copy, baseline, builder):
    roles = _answer_key(builder, baseline)["roles"]
    token = roles["clean_A"]["token"]
    receipt_rel = f"receipts/{token}.jws"
    duplicate_rel = "receipts/duplicate_api.jws"
    instruction_rel = f"instructions/{token}.json"
    (pack_copy / duplicate_rel).write_bytes((pack_copy / receipt_rel).read_bytes())
    (pack_copy / instruction_rel).unlink()

    manifest_path = pack_copy / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    receipt_entry = next(a for a in manifest["artifacts"] if a["path"] == receipt_rel)
    manifest["artifacts"] = [a for a in manifest["artifacts"] if a["path"] != instruction_rel]
    manifest["artifacts"].append({**receipt_entry, "path": duplicate_rel})
    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    rc, doc = _verify(pack_copy)
    assert rc == 1
    assert "DUPLICATE_METER_EVENT_IDENTIFIER" in doc["facts"]["mechanical_integrity_findings"]


def test_control_outer_and_evaluated_payment_ids_must_match(pack_copy, baseline, builder):
    _mutate_control_and_reseal(
        pack_copy, baseline, builder, "blocked_C",
        lambda control: control.update({"end_to_end_id": "e2e_contradictory_outer"}),
    )
    rc, doc = _verify(pack_copy)
    assert rc == 1
    assert "CONTROL_INSTRUCTION_MISMATCH" in doc["facts"]["mechanical_integrity_findings"]


def test_control_check_version_is_enforced(pack_copy, baseline, builder):
    _mutate_control_and_reseal(
        pack_copy, baseline, builder, "blocked_C",
        lambda control: control.update({"v": 2}),
    )
    rc, doc = _verify(pack_copy)
    assert rc == 1
    assert "SCHEMA_INVALID" in doc["facts"]["mechanical_integrity_findings"]


@pytest.mark.parametrize(
    "mutation",
    ["slot", "inclusion_count", "unsealed_external", "duplicate_external", "receipt_external"],
)
def test_clock_slot_and_external_leaf_metadata_are_recomputed(pack_copy, builder, mutation):
    clock_path = pack_copy / "clock_proof.json"
    clock = json.loads(clock_path.read_text(encoding="utf-8"))
    meta = clock["slot_metadata"]
    if mutation == "slot":
        clock["slot"] = "20000101T00Z"
    elif mutation == "inclusion_count":
        clock["inclusions"][0]["leaf_count"] = 7
    elif mutation == "unsealed_external":
        meta["external_leaves"][0] = "00" * 32
    elif mutation == "duplicate_external":
        meta["external_leaves"][0] = meta["external_leaves"][1]
    else:
        verifier = _load_module("verifier_external_inventory_under_test", VERIFIER)
        receipt = next(
            p for p in (pack_copy / "receipts").glob("*.jws")
            if _jws_payload(p.read_text(encoding="ascii"))["kind"] == "api_call"
        )
        meta["external_leaves"][0] = verifier.leaf_of_jws(receipt.read_text(encoding="ascii"))
    clock_path.write_text(json.dumps(clock, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    builder.retouch_manifest(pack_copy)

    rc, doc = _verify(pack_copy)
    assert rc == 1, mutation
    assert "CLOCK_METADATA_MISMATCH" in doc["facts"]["mechanical_integrity_findings"]


def test_ots_path_resolution_cannot_escape_the_pack(pack_copy, monkeypatch):
    clock = json.loads((pack_copy / "clock_proof.json").read_text(encoding="utf-8"))
    filename = clock["ots_files"][0]["file"]
    original_resolve = Path.resolve

    def escaped_resolve(self, strict=False):
        if self.parent == pack_copy and self.name == filename:
            return pack_copy.parent / "outside" / filename
        return original_resolve(self, strict=strict)

    monkeypatch.setattr(Path, "resolve", escaped_resolve)
    verifier = _load_module("verifier_ots_path_under_test", VERIFIER)
    doc = verifier.verify_pack(pack_copy)
    assert doc["facts"]["exit_code"] == 1
    assert "PATH_TRAVERSAL" in doc["facts"]["mechanical_integrity_findings"]


def test_nested_unlisted_artifact_rejected(pack_copy):
    nested = pack_copy / "receipts" / "nested" / "invalid.jws"
    nested.parent.mkdir()
    nested.write_text("not a receipt", encoding="ascii")
    rc, doc = _verify(pack_copy)
    assert rc == 1
    assert "UNLISTED_ARTIFACT" in doc["facts"]["mechanical_integrity_findings"]


def test_bank_settlement_timestamp_is_required(pack_copy, builder):
    _edit_json(
        pack_copy / "bank_statement.json",
        lambda bank: bank["rows"][0].pop("settled_at_unix"),
    )
    builder.retouch_manifest(pack_copy)
    rc, doc = _verify(pack_copy)
    assert rc == 1
    assert "SCHEMA_INVALID" in doc["facts"]["mechanical_integrity_findings"]


def test_duplicate_jwks_key_identifier_rejected(pack_copy, builder):
    _edit_json(
        pack_copy / "jwks.json",
        lambda jwks: jwks["keys"].append(dict(jwks["keys"][0])),
    )
    builder.retouch_manifest(pack_copy)
    rc, doc = _verify(pack_copy)
    assert rc == 1
    assert "DUPLICATE_JWKS_KEY_ID" in doc["facts"]["mechanical_integrity_findings"]


def test_matched_bank_row_mutation_rejected(pack_copy, baseline, builder):
    roles = _answer_key(builder, baseline)["roles"]
    e2e = roles["clean_A"]["end_to_end_id"]

    def mutate(bank: dict) -> None:
        row = next(r for r in bank["rows"] if r["end_to_end_id"] == e2e)
        row["amount"] = "4250.01"

    _edit_json(pack_copy / "bank_statement.json", mutate)
    builder.retouch_manifest(pack_copy)
    rc, doc = _verify(pack_copy)
    assert rc == 1
    assert doc["facts"]["mechanical_integrity_findings"] == ["BANK_ROW_JOIN_MISMATCH"]


def test_post_seal_reveal_preserves_root_and_changes_coverage(tmp_path, baseline, builder):
    dest = tmp_path / "revealed"
    result = builder.reveal_pack(baseline["public"], baseline["private"], dest)
    assert len(result["revealed"]) == 4
    rc_before, before = _verify(baseline["public"])
    rc_after, after = _verify(dest)
    assert rc_before == 0 and rc_after == 0
    assert before["facts"] == builder.EXPECTED_BASELINE
    assert after["facts"] == _expected_reveal_facts(builder)
    assert before["anchors"]["recomputed_root_sha256"] == after["anchors"]["recomputed_root_sha256"]
    assert before["anchors"]["anchored_root_matches"] is True
    assert after["anchors"]["anchored_root_matches"] is True
    assert before["facts"]["slot_leaf_count"] == after["facts"]["slot_leaf_count"] == 8
    assert before["facts"]["unexplained_sealed_leaf_count"] == 2
    assert after["facts"]["unexplained_sealed_leaf_count"] == 0
    assert before["facts"]["presented_explained_leaf_count"] == 6
    assert after["facts"]["presented_explained_leaf_count"] == 8
    assert before["facts"]["presented_api_receipt_count"] == 2
    assert after["facts"]["presented_api_receipt_count"] == 3
    assert before["facts"]["ledger_rows_without_presented_receipt"] == 1
    assert after["facts"]["ledger_rows_without_presented_receipt"] == 0
    assert before["facts"]["bank_rows_without_presented_receipt"] == 2
    assert after["facts"]["bank_rows_without_presented_receipt"] == 1
    text = _run_verifier(dest).stdout
    line = next(line for line in text.splitlines() if "e2e_9c1f4a7b: GBP 900.00" in line)
    assert "Control decision: DENY (approved-payee rule not met)" in line
    assert "dispatch recorded: yes" in line
    assert "receipt presented: yes" in line
    assert "Bank row bank_4c0e5f81 matches the presented instruction" in line
    assert "3 matched to presented receipts; 1 without a presented receipt." in text


def test_pre_seal_bypass_remains_unmatched_after_reveal(tmp_path, baseline, builder):
    roles = _answer_key(builder, baseline)["roles"]
    e2e = roles["bypass_E"]["end_to_end_id"]
    assert roles["bypass_E"]["public_before_reveal"] == "bank_assertion_only"
    assert roles["bypass_E"]["expected_leaves"] == 0
    dest = tmp_path / "revealed"
    builder.reveal_pack(baseline["public"], baseline["private"], dest)
    rc, doc = _verify(dest)
    assert rc == 0
    assert doc["facts"]["bank_rows_without_presented_receipt"] == 1
    finding = next(
        f for f in doc["evidence_findings"] if f["code"] == "BANK_ASSERTION_WITHOUT_PRESENTED_RECEIPT"
    )
    assert finding["detail"] == [e2e]
    for sub in PUBLIC_ARTIFACT_DIRS:
        for path in sorted((dest / sub).glob("*")):
            assert e2e not in path.read_text(encoding="utf-8", errors="ignore")
    bank = json.loads((dest / "bank_statement.json").read_text(encoding="utf-8"))
    assert [r["end_to_end_id"] for r in bank["rows"] if r["end_to_end_id"] == e2e] == [e2e]


def test_answer_key_commitment_and_withheld_hashes(tmp_path, baseline, builder):
    key, digest = builder.load_answer_key(baseline["private"])
    committed = (baseline["public"] / "answer_key.sha256").read_text(encoding="utf-8").strip()
    assert committed == digest
    token = key["roles"]["overridden_D"]["token"]
    expected_paths = {
        f"control_checks/{token}.json",
        f"instructions/{token}.json",
        f"attestations/att_{token}.jws",
        f"receipts/{token}.jws",
    }
    assert {a["path"] for a in key["withheld_artifacts"]} == expected_paths
    for entry in key["withheld_artifacts"]:
        assert not (baseline["public"] / entry["path"]).exists()
        blob = (baseline["private"] / "artifacts" / entry["path"]).read_bytes()
        assert hashlib.sha256(blob).hexdigest() == entry["sha256"]

    # the private store holds the answer key and the held-back artifacts only; no key material
    private_files = {
        p.relative_to(baseline["private"]).as_posix()
        for p in baseline["private"].rglob("*")
        if p.is_file()
    }
    assert private_files == {"answer_key.json"} | {f"artifacts/{rel}" for rel in expected_paths}
    for rel in private_files:
        blob = (baseline["private"] / rel).read_bytes()
        assert b"PRIVATE KEY" not in blob and b"BEGIN " not in blob

    # tampered private answer key fails the public commitment
    bad_key_private = tmp_path / "private_bad_key"
    shutil.copytree(baseline["private"], bad_key_private)
    _edit_json(bad_key_private / "answer_key.json", lambda k: k.update({"note": k["note"] + " tampered"}))
    with pytest.raises(ValueError, match="commitment mismatch"):
        builder.reveal_pack(baseline["public"], bad_key_private, tmp_path / "reveal_bad_key")

    # tampered held-back artifact fails its recorded hash
    bad_file_private = tmp_path / "private_bad_file"
    shutil.copytree(baseline["private"], bad_file_private)
    victim = bad_file_private / "artifacts" / sorted(expected_paths)[-1]
    data = bytearray(victim.read_bytes())
    data[0] = ord("x") if data[0] != ord("x") else ord("y")
    victim.write_bytes(bytes(data))
    with pytest.raises(ValueError, match="hash mismatch"):
        builder.reveal_pack(baseline["public"], bad_file_private, tmp_path / "reveal_bad_file")

    # tampered public commitment file refuses the reveal
    bad_public = tmp_path / "public_bad_commitment"
    shutil.copytree(baseline["public"], bad_public)
    (bad_public / "answer_key.sha256").write_text("0" * 64 + "\n", encoding="utf-8")
    with pytest.raises(ValueError, match="commitment mismatch"):
        builder.reveal_pack(bad_public, baseline["private"], tmp_path / "reveal_bad_public")


def test_public_pack_has_no_role_or_private_material_leak(baseline, builder):
    pack = baseline["public"]
    manifest = json.loads((pack / "manifest.json").read_text(encoding="utf-8"))
    names = [p.relative_to(pack).as_posix() for p in pack.rglob("*") if p.is_file()]
    names += [a["path"] for a in manifest["artifacts"]]
    for name in names:
        for token in ROLE_TOKENS_PROSE:
            assert token not in name.lower(), f"public id {name!r} leaks role word {token!r}"

    text_files = [
        p for p in pack.rglob("*")
        if p.is_file() and p.name != "verify_offline.py"
        and p.suffix in (".md", ".json", ".sha256", ".jws", ".ots", ".txt")
    ]
    prose_files = [p for p in text_files if p.suffix in (".md", ".json", ".sha256")]
    for path in text_files:
        text = path.read_text(encoding="utf-8", errors="ignore")
        for token in ROLE_TOKENS_STRICT:
            assert token not in text, f"{path.relative_to(pack)} leaks {token!r}"
    for path in prose_files:
        lowered = path.read_text(encoding="utf-8", errors="ignore").lower()
        for token in ROLE_TOKENS_PROSE:
            assert token not in lowered, f"{path.relative_to(pack)} leaks role word {token!r}"

    key, _digest = builder.load_answer_key(baseline["private"])
    assert not (pack / "stage2_private").exists()
    key_blob = (baseline["private"] / "answer_key.json").read_bytes()
    for path in text_files:
        blob = path.read_bytes()
        assert b"stage2_private" not in blob
        assert b"metrecept_stage2_answer_key" not in blob
        assert key_blob not in blob
    for entry in key["withheld_artifacts"]:
        blob = (baseline["private"] / "artifacts" / entry["path"]).read_bytes()
        for path in text_files:
            assert blob not in path.read_bytes(), f"held-back bytes appear in {path.relative_to(pack)}"

    text_out = _run_verifier(pack)
    assert text_out.returncode == 0
    lowered_out = text_out.stdout.lower()
    for token in ROLE_TOKENS_PROSE:
        assert token not in lowered_out, f"verifier text output leaks {token!r}"
    _rc, doc = _verify(pack)
    payload = json.dumps(doc, sort_keys=True).lower()
    for token in ROLE_TOKENS_PROSE:
        assert token not in payload, f"verifier json output leaks {token!r}"


def test_json_stdout_is_single_document_and_matches_report_out(tmp_path, baseline):
    report = tmp_path / "nested" / "report.json"
    res = _run_verifier(baseline["public"], "--format", "json", "--report-out", str(report))
    assert res.returncode == 0
    assert res.stdout.startswith("{") and res.stdout.rstrip("\n").endswith("}")
    assert res.stdout.count("\n") == 1
    doc = json.loads(res.stdout)
    assert json.loads(report.read_text(encoding="utf-8")) == doc
    assert doc["facts"]["exit_code"] == 0


_ISOLATED_WRAPPER = "\n".join([
    "import importlib.abc, runpy, socket, sys",
    "class _Block(importlib.abc.MetaPathFinder):",
    "    def find_spec(self, name, path=None, target=None):",
    "        if name.split('.')[0] in {'at_utility', 'metrecept_ledger', 'ohm_mcp'}:",
    "            raise ImportError('blocked import: ' + name)",
    "        return None",
    "sys.meta_path.insert(0, _Block())",
    "def _no_socket(*args, **kwargs):",
    "    raise OSError('network disabled by the gate')",
    "socket.socket = _no_socket",
    "socket.create_connection = _no_socket",
    "script = sys.argv[1]",
    "sys.argv = [script, '--format', 'json']",
    "runpy.run_path(script, run_name='__main__')",
])


def test_verifier_runs_outside_repo_without_network(tmp_path, baseline, builder):
    outside = tmp_path / "outside_pack"
    shutil.copytree(baseline["public"], outside)
    assert ROOT.resolve() not in outside.resolve().parents
    res = subprocess.run(
        [sys.executable, "-I", "-c", _ISOLATED_WRAPPER, str(outside / "verify_offline.py")],
        capture_output=True,
        text=True,
        timeout=180,
        cwd=str(tmp_path),
    )
    assert res.returncode == 0, res.stderr[-800:]
    doc = json.loads(res.stdout)
    assert doc["facts"] == builder.EXPECTED_BASELINE
    assert doc["mechanical_integrity"] == "VALID"


def test_pending_ots_is_not_called_bitcoin_confirmed(baseline):
    clock = json.loads((baseline["public"] / "clock_proof.json").read_text(encoding="utf-8"))
    assert clock["commitment"]["status"] == "calendar_pending_bitcoin"
    assert "no calendar was contacted" in clock["commitment"]["note"]
    rc, doc = _verify(baseline["public"])
    assert rc == 0
    assert doc["anchors"]["anchor_confirmation"] == "not_established"
    assert doc["anchors"]["anchor_state"] == "clock_container_pending_unverified"
    assert doc["facts"]["anchored_root_matches"] is True
    assert "bitcoin_confirmed" not in json.dumps(doc)
    text_out = _run_verifier(baseline["public"])
    assert text_out.returncode == 0
    assert "Bitcoin block confirmation is not established" in text_out.stdout
    assert "bitcoin_confirmed" not in text_out.stdout.lower()
    assert "bitcoin-confirmed" not in text_out.stdout.lower()


def test_unexpected_presented_leaf_rejected(pack_copy):
    jwks = json.loads((pack_copy / "jwks.json").read_text(encoding="utf-8"))
    kid = next(
        k["kid"] for k in jwks["keys"] if k.get("kty") == "OKP" and k.get("crv") == "Ed25519"
    )
    pipe_key = Ed25519PrivateKey.from_private_bytes(_b64u_dec(RECEIPT_SEED))
    payload = {
        "v": 1, "kind": "api_call", "iat": int(FIXED_CLOCK), "region": "local",
        "plane": "python", "model": "", "tokens_replayed": 0, "pipe_usd": 0.003,
        "request_sha256": "ab" * 32, "tenant_sha256": "c" * 16, "admit": "allow",
        "rl_epoch": "20261217", "meter_event_id": "deadbeefdeadbeefdeadbeefdeadbeef",
    }
    token = _sign_jws(payload, pipe_key, kid)
    _write_bytes(pack_copy / "receipts" / "extra.jws", token.encode("ascii"))
    manifest = json.loads((pack_copy / "manifest.json").read_text(encoding="utf-8"))
    manifest["artifacts"].append({
        "path": "receipts/extra.jws",
        "kind": "receipt",
        "sha256": hashlib.sha256(token.encode("ascii")).hexdigest(),
    })
    (pack_copy / "manifest.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    rc, doc = _verify(pack_copy)
    assert rc == 1
    findings = doc["facts"]["mechanical_integrity_findings"]
    assert "PRESENTED_LEAF_NOT_IN_SLOT" in findings
    assert "SIGNATURE_INVALID" not in findings


def test_path_traversal_rejected(tmp_path, baseline, pack_copy):
    def poison(pack: Path, bad_path: str) -> None:
        manifest = json.loads((pack / "manifest.json").read_text(encoding="utf-8"))
        manifest["artifacts"][0]["path"] = bad_path
        (pack / "manifest.json").write_text(
            json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )

    poison(pack_copy, "../outside.json")
    res = _run_verifier(pack_copy, "--format", "json")
    assert res.returncode == 1
    doc = json.loads(res.stdout)
    assert doc["facts"]["mechanical_integrity_findings"] == ["PATH_TRAVERSAL"]

    second = tmp_path / "pack_absolute"
    shutil.copytree(baseline["public"], second)
    poison(second, "C:/Windows/win.ini")
    res = _run_verifier(second, "--format", "json")
    assert res.returncode == 1
    doc = json.loads(res.stdout)
    assert doc["facts"]["mechanical_integrity_findings"] == ["PATH_TRAVERSAL"]


def test_signature_tamper_rejected(pack_copy, baseline, builder):
    roles = _answer_key(builder, baseline)["roles"]
    token = roles["clean_A"]["token"]
    path = pack_copy / "receipts" / f"{token}.jws"
    head, body, sig = path.read_text(encoding="ascii").strip().split(".")
    payload = json.loads(_b64u_dec(body))
    payload["pipe_usd"] = 0.004
    tampered_body = _b64u(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode())
    path.write_text(f"{head}.{tampered_body}.{sig}", encoding="ascii")
    builder.retouch_manifest(pack_copy)
    rc, doc = _verify(pack_copy)
    assert rc == 1
    assert "SIGNATURE_INVALID" in doc["facts"]["mechanical_integrity_findings"]


def test_malformed_json_rejected(pack_copy, baseline, builder):
    victim = sorted((pack_copy / "control_checks").glob("*.json"))[0]
    victim.write_text('{"v": 1, "broken":', encoding="utf-8")
    builder.retouch_manifest(pack_copy)
    res = _run_verifier(pack_copy, "--format", "json")
    assert res.returncode == 1
    doc = json.loads(res.stdout)
    assert doc["facts"]["mechanical_integrity_findings"] == ["MALFORMED_JSON"]
    assert doc["mechanical_findings"][0]["detail"].startswith(victim.relative_to(pack_copy).as_posix())


def test_duplicate_bank_identifier_rejected(pack_copy, builder):
    def duplicate(bank: dict) -> None:
        clone = dict(bank["rows"][0])
        clone["end_to_end_id"] = "e2e_dupe"
        clone["amount"] = "1.00"
        bank["rows"].append(clone)

    _edit_json(pack_copy / "bank_statement.json", duplicate)
    builder.retouch_manifest(pack_copy)
    rc, doc = _verify(pack_copy)
    assert rc == 1
    assert doc["facts"]["mechanical_integrity_findings"] == ["DUPLICATE_BANK_IDENTIFIER"]







