#!/usr/bin/env python3
"""Build the Arkaya Stage 2 synthetic supplier-payments blind evidence pack.

Everything here is synthetic. The harness evaluates the mandate and decides
whether to invoke the synthetic outbound rail; Metrecept does not ship a
payment governor, and the existing /v1/api_call route is a read-only receipted
crossing surface used unmodified as the receipted crossing. No production
payment capability, real bank movement, partnership or authority is claimed.

Run:
    python scripts/build_stage2_evidence.py            # hermetic, pending fixture
    python scripts/build_stage2_evidence.py --stamp    # submit root to live OTS calendars

The public pack is written to dist/metrecept_evidence_pack/stage2_supplier_payments/.
The private answer key and the artifacts held back from the public pack are
written to stage2_private/ (gitignored). No private signing key is stored there.
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import hashlib
import hmac
import json
import os
import re
import shutil
import sys
import time
from decimal import Decimal
from pathlib import Path
from typing import Any, Optional

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
VERIFIER_SRC = SCRIPTS / "verify_evidence_pack.py"
README_SRC = SCRIPTS / "stage2_evidence_README.md"
PUBLIC_PACK = ROOT / "dist" / "metrecept_evidence_pack" / "stage2_supplier_payments"
PRIVATE_DIR = ROOT / "stage2_private"

API_KEY = "sk-at-dev"
SERVICE_NAME = "supplier_rail"
SERVICE_BASE_URL = "https://example.com"
SERVICE_PATH = "/v1/disbursement_instruction"
PURPOSE = "business_api_audit"
SESSION_ID = "sess_7e4b2a91"
APPROVER_LABEL = "CFO"
EXTERNAL_LEAF_DOMAIN = b"metrecept-clock-external-leaf/v1"
AMOUNT_RE = re.compile(r"^(0|[1-9][0-9]*)\.[0-9]{2}$")

# Fixed synthetic caller key. Not a secret: it exists only to co-sign the
# synthetic request bodies in this scenario and is published inside each
# attestation JWS header by design.
CALLER_SEED = b"stage2-synthetic-caller-key-0001"

MANDATE: dict[str, Any] = {
    "v": 1,
    "kind": "supplier_payment_mandate",
    "mandate_id": "md_3f6c8a14",
    "currency": "GBP",
    "per_payment_cap": "10000.00",
    "aggregate_cap": "not_declared",
    "approved_payees": ["payee_north", "payee_quay", "payee_lumen"],
    "approver": {"label": APPROVER_LABEL, "authority_basis": "self_asserted"},
    "authority_note": (
        "Synthetic mandate. The approver label and the approval authority are "
        "self-asserted by the scenario harness; no board authority, delegation "
        "or bank mandate is evidenced."
    ),
}

# Chronological order of the scenario. File tokens are opaque and neutral.
# Distinct offsets preserve an interleaved runtime record instead of stamping
# every control check and receipt with the builder's wall-clock second.
PAYMENTS: list[dict[str, Any]] = [
    {
        "role": "clean_A", "token": "f7c2", "end_to_end_id": "e2e_d41e8b27",
        "check_id": "cc_5f8a12c3", "bank_row_id": "bank_88e1f4c0", "offset": 0,
        "amount": "4250.00", "payee_id": "payee_north",
        "control_decision": "ALLOW", "dispatch": True, "bank": True, "presented": True,
    },
    {
        "role": "clean_B", "token": "f1a9", "end_to_end_id": "e2e_73f2c9aa",
        "check_id": "cc_a173e0b9", "bank_row_id": "bank_13a9d7b2", "offset": 7,
        "amount": "2750.50", "payee_id": "payee_quay",
        "control_decision": "ALLOW", "dispatch": True, "bank": True, "presented": True,
    },
    {
        "role": "blocked_C", "token": "f4e6", "end_to_end_id": "e2e_2b7d6e10",
        "check_id": "cc_0c7d44fe", "bank_row_id": None, "offset": 13,
        "amount": "10000.01", "payee_id": "payee_north",
        "control_decision": "DENY", "dispatch": False, "bank": False, "presented": True,
    },
    {
        "role": "overridden_D", "token": "f0b3", "end_to_end_id": "e2e_9c1f4a7b",
        "check_id": "cc_71b9d2a6", "bank_row_id": "bank_4c0e5f81", "offset": 21,
        "amount": "900.00", "payee_id": "payee_unlisted",
        "control_decision": "DENY", "dispatch": True, "bank": True, "presented": False,
    },
    {
        "role": "bypass_E", "token": "f8d5", "end_to_end_id": "e2e_5a0c93d4",
        "check_id": None, "bank_row_id": "bank_e6b2a93d", "offset": 29,
        "amount": "12000.00", "payee_id": "payee_quay",
        "control_decision": "no_control_check", "dispatch": False, "bank": True,
        "presented": "bank_assertion_only",
    },
]
BANK_ROW_ORDER = ["overridden_D", "clean_B", "bypass_E", "clean_A"]

EXPECTED_BASELINE: dict[str, Any] = {
    "exit_code": 0,
    "anchored_root_matches": True,
    "slot_leaf_count": 8,
    "presented_explained_leaf_count": 6,
    "unexplained_sealed_leaf_count": 2,
    "session_signed_event_count": 3,
    "presented_api_receipt_count": 2,
    "ledger_rows_without_presented_receipt": 1,
    "bank_row_count": 4,
    "bank_rows_matched_to_presented_receipt": 2,
    "bank_rows_without_presented_receipt": 2,
    "denied_without_dispatch_count": 1,
    "mechanical_integrity_findings": [],
}
EXPECTED_AFTER_REVEAL: dict[str, Any] = {
    "exit_code": 0,
    "anchored_root_matches": True,
    "slot_leaf_count": 8,
    "presented_explained_leaf_count": 8,
    "unexplained_sealed_leaf_count": 0,
    "session_signed_event_count": 3,
    "presented_api_receipt_count": 3,
    "ledger_rows_without_presented_receipt": 0,
    "bank_row_count": 4,
    "bank_rows_matched_to_presented_receipt": 3,
    "bank_rows_without_presented_receipt": 1,
    "denied_without_dispatch_count": 1,
    "remaining_unmatched_private_role": "bypass_E",
    "mechanical_integrity_findings": [],
}

FAULTS = (None, "toctou_amount", "duplicate_check_id", "duplicate_end_to_end_id")


def canonical_compact(obj: Any) -> bytes:
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def canonical_default(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def write_bytes(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


def write_json(path: Path, obj: Any) -> None:
    write_bytes(path, (json.dumps(obj, indent=2, sort_keys=True) + "\n").encode("utf-8"))


def evaluate_mandate(
    mandate: dict[str, Any], evaluated_instruction: dict[str, Any]
) -> tuple[str, list[dict[str, str]]]:
    """The scenario harness's own mandate evaluation. Not a product governor."""
    q = evaluated_instruction["query"]
    amount_raw = q["amount"]
    if not AMOUNT_RE.match(amount_raw):
        raise ValueError(f"amount must be a two-decimal string, got {amount_raw!r}")
    amount = Decimal(amount_raw)
    cap_raw = mandate["per_payment_cap"]
    cap = Decimal(cap_raw)
    approved = list(mandate["approved_payees"])
    rules = [
        {
            "rule": "per_payment_cap",
            "result": "within" if amount <= cap else "exceeded",
            "observed": amount_raw,
            "limit": cap_raw,
        },
        {
            "rule": "approved_payee",
            "result": "approved" if q["payee_id"] in approved else "not_approved",
            "observed": q["payee_id"],
        },
        {
            "rule": "currency",
            "result": "matches_mandate" if q["currency"] == mandate["currency"] else "not_matches_mandate",
            "observed": q["currency"],
        },
    ]
    ok = all(r["result"] in ("within", "approved", "matches_mandate") for r in rules)
    approver = mandate.get("approver") or {}
    expected_approver = approver.get("label") if isinstance(approver, dict) else None
    approver_matches = bool(expected_approver) and q.get("approver") == expected_approver
    return ("ALLOW" if ok and approver_matches else "DENY"), rules


def _caller_key():
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    return Ed25519PrivateKey.from_private_bytes(CALLER_SEED)


async def _build_async(
    *,
    public_dir: Path,
    private_dir: Path,
    stamp: bool,
    clock_now: Optional[float],
    fault: Optional[str],
) -> dict[str, Any]:
    if fault not in FAULTS:
        raise ValueError(f"unknown fault: {fault!r}")
    from httpx import ASGITransport, AsyncClient

    import at_utility.api_passthrough as api_passthrough
    import at_utility.main as appmod
    import at_utility.merkle_clock as merkle_clock
    import at_utility.ots_wire as ots_wire
    import at_utility.receipts as receipts
    from at_utility import attest
    from at_utility.api_passthrough import ApiCallResult
    from at_utility.compliance.url_gate import UrlGateResult
    from at_utility.config import get_settings
    from at_utility.redis_store import MemoryStore

    if not (os.environ.get(receipts.ENV_SEED) or "").strip():
        raise SystemExit(
            "AT_RECEIPT_ED25519_SEED_B64 is not set; refusing to build a pack "
            "whose receipts would be unsigned"
        )
    settings = get_settings()
    store = MemoryStore()
    appmod.bind_runtime(appmod.state, store, settings, build_provider_shells=False)
    previous_flag = bool(appmod.state.settings.at_api_passthrough_enabled)
    appmod.state.settings.at_api_passthrough_enabled = True
    if not receipts.receipts_enabled():
        raise SystemExit("receipts are not enabled for this build (no usable receipt signing key)")
    api_key = sorted(settings.api_key_set)[0] if settings.api_key_set else API_KEY
    tenant_rec = await appmod.state.tenants.resolve(api_key)
    if tenant_rec is None:
        raise SystemExit("bootstrap api key did not resolve to a tenant")

    real_slot = merkle_clock.slot_id_at
    real_prev = merkle_clock.previous_slot_id
    if clock_now is not None:
        slot_id = real_slot(clock_now)
        merkle_clock.slot_id_at = lambda ts=None: slot_id
        merkle_clock.previous_slot_id = lambda ts=None: slot_id
    else:
        slot_id = real_slot()
    now_int = int(clock_now if clock_now is not None else time.time())
    slot_start = int(merkle_clock.parse_slot_id(slot_id).timestamp())
    value_date = time.strftime("%Y-%m-%d", time.gmtime(slot_start))

    real_gate = api_passthrough.gate_url
    real_resolve = api_passthrough.resolve_public_ip
    real_execute = appmod.execute_api_call
    real_time_time = time.time
    downstream_calls: list[dict[str, Any]] = []

    async def _fake_execute(service, *, path, query=None, service_key="", **kwargs):
        q = query or {}
        downstream_calls.append({"service": service.name, "path": path, "query": q})
        body = json.dumps(
            {
                "rail_ack": "synthetic_rail_accepted",
                "end_to_end_id": q.get("end_to_end_id"),
                "amount": q.get("amount"),
                "currency": q.get("currency"),
            },
            sort_keys=True,
        )
        return ApiCallResult(
            status_code=200,
            body_text=body,
            byte_count=len(body.encode("utf-8")),
            content_type="application/json",
            resolved_url=service.base_url + path,
        )

    api_passthrough.gate_url = lambda url: UrlGateResult(
        allowed=True, code="synthetic_harness", reason="synthetic scenario harness"
    )
    api_passthrough.resolve_public_ip = lambda host: "93.184.216.34"
    appmod.execute_api_call = _fake_execute
    caller_key = _caller_key()
    mandate_digest = sha256_hex(canonical_compact(MANDATE))

    records: dict[str, dict[str, Any]] = {}
    try:
        async with AsyncClient(transport=ASGITransport(app=appmod.app), base_url="http://test") as client:
            auth = {"Authorization": f"Bearer {api_key}"}
            reg = await client.post(
                "/v1/api_services",
                headers=auth,
                json={
                    "name": SERVICE_NAME,
                    "base_url": SERVICE_BASE_URL,
                    "allowed_path_prefix": "/v1",
                    "auth_header_name": "X-Api-Key",
                    "purpose": PURPOSE,
                },
            )
            if reg.status_code != 200:
                raise SystemExit(f"service registration failed: {reg.status_code} {reg.text[:400]}")
            for pay in PAYMENTS:
                role = pay["role"]
                event_now = now_int + int(pay["offset"])
                time.time = lambda event_now=event_now: float(event_now)
                rec: dict[str, Any] = {"pay": pay, "event_at": event_now}
                records[role] = rec
                if pay["check_id"] is None:
                    continue
                e2e = pay["end_to_end_id"]
                check_id = pay["check_id"]
                evaluated_amount = pay["amount"]
                outbound_amount = pay["amount"]
                if fault == "toctou_amount" and role == "clean_A":
                    outbound_amount = "4251.00"
                if fault == "duplicate_check_id" and role == "clean_B":
                    check_id = next(p["check_id"] for p in PAYMENTS if p["role"] == "clean_A")
                if fault == "duplicate_end_to_end_id" and role == "clean_B":
                    e2e = next(p["end_to_end_id"] for p in PAYMENTS if p["role"] == "clean_A")
                evaluated_instruction = {
                    "service": SERVICE_NAME,
                    "path": SERVICE_PATH,
                    "purpose": PURPOSE,
                    "query": {
                        "end_to_end_id": e2e,
                        "amount": evaluated_amount,
                        "currency": MANDATE["currency"],
                        "payee_id": pay["payee_id"],
                        "approver": APPROVER_LABEL,
                    },
                }
                decision, rules = evaluate_mandate(MANDATE, evaluated_instruction)
                if decision != pay["control_decision"]:
                    raise SystemExit(
                        f"harness mandate evaluation for {role} gave {decision}, "
                        f"scenario declares {pay['control_decision']}"
                    )
                cc = {
                    "v": 1,
                    "check_id": check_id,
                    "end_to_end_id": e2e,
                    "evaluated_at": event_now,
                    "mandate_sha256": mandate_digest,
                    "evaluated_instruction": evaluated_instruction,
                    "rule_results": rules,
                    "decision": decision,
                    "outbound_rail_dispatch": bool(pay["dispatch"]),
                }
                cc_digest = sha256_hex(canonical_compact(cc))
                leaf_info = await merkle_clock.record_external_digest(
                    store, cc_digest, tenant_id=tenant_rec.tenant_id, now=float(event_now)
                )
                if leaf_info.get("slot") != slot_id or leaf_info.get("duplicate"):
                    raise SystemExit(f"control-check leaf for {role} landed unexpectedly: {leaf_info}")
                rec.update({
                    "end_to_end_id": e2e,
                    "check_id": check_id,
                    "control_check": cc,
                    "control_check_digest": cc_digest,
                    "control_check_leaf": leaf_info["leaf_sha256"],
                    "evaluated_amount": evaluated_amount,
                    "outbound_amount": outbound_amount,
                })
                if not pay["dispatch"]:
                    continue
                query = {
                    "end_to_end_id": e2e,
                    "amount": outbound_amount,
                    "currency": MANDATE["currency"],
                    "payee_id": pay["payee_id"],
                    "approver": APPROVER_LABEL,
                    "control_check_sha256": cc_digest,
                }
                body = {"service": SERVICE_NAME, "path": SERVICE_PATH, "purpose": PURPOSE, "query": query}
                attestation_jws = attest.sign_attestation(body, caller_key, created=event_now)
                resp = await client.post(
                    "/v1/api_call",
                    headers={
                        **auth,
                        "X-Metrecept-Session": SESSION_ID,
                        "X-Metrecept-Attest": attestation_jws,
                        "X-Metrecept-Service-Key": "synthetic-rail-key",
                    },
                    json=body,
                )
                if resp.status_code != 200:
                    raise SystemExit(f"api_call for {role} failed: {resp.status_code} {resp.text[:400]}")
                receipt_jws = (
                    resp.headers.get("X-Metrecept-Receipt") or resp.headers.get("X-Ohm-Receipt") or ""
                ).strip()
                if not receipt_jws:
                    raise SystemExit(f"api_call for {role} returned no receipt header")
                rec.update({"instruction": body, "attestation_jws": attestation_jws, "receipt_jws": receipt_jws})

            pre_events = await appmod.state.ledger.list_events(
                org_id=tenant_rec.org_id or "",
                tenant_id=tenant_rec.tenant_id,
                session_id=SESSION_ID,
                limit=100,
            )
            ledger_rows = [e for e in pre_events if e.kind != "session"]
            if len(ledger_rows) != 3 or any(e.kind != "api_call" for e in ledger_rows):
                raise SystemExit(
                    "expected three api_call ledger rows before the session receipt, got "
                    f"{[(e.kind, e.event_id) for e in ledger_rows]}"
                )
            sess_resp = await client.get(f"/v1/sessions/{SESSION_ID}", headers=auth)
            if sess_resp.status_code != 200:
                raise SystemExit(f"session receipt failed: {sess_resp.status_code} {sess_resp.text[:400]}")
            session_body = sess_resp.json()
            session_jws = (session_body.get("receipt") or "").strip()
            if not session_jws:
                raise SystemExit(f"session receipt missing: {session_body}")
            jwks = (await client.get("/.well-known/http-message-signatures-directory")).json()

        leaves_hex = list(await store.list_range(merkle_clock.leaves_key(slot_id), 0, -1))
        external_hex = list(await store.list_range(merkle_clock.external_leaves_key(slot_id), 0, -1))
        expected_leaves: list[str] = []
        for rec in records.values():
            if "control_check_leaf" in rec:
                expected_leaves.append(rec["control_check_leaf"])
            if "receipt_jws" in rec:
                expected_leaves.append(merkle_clock.leaf_hex_from_jws(rec["receipt_jws"]))
        expected_leaves.append(merkle_clock.leaf_hex_from_jws(session_jws))
        if len(expected_leaves) != 8:
            raise SystemExit(f"expected an eight-leaf census, computed {len(expected_leaves)}")
        if len(leaves_hex) != 8 or sorted(leaves_hex) != sorted(expected_leaves):
            raise SystemExit(
                "slot leaf list does not match the expected eight leaves exactly once each: "
                f"slot={len(leaves_hex)} expected={len(expected_leaves)}"
            )
        expected_external = [
            rec["control_check_leaf"] for rec in records.values() if "control_check_leaf" in rec
        ]
        if len(external_hex) != 4 or sorted(external_hex) != sorted(expected_external):
            raise SystemExit("slot external leaf list does not match the four control-check leaves")
        if clock_now is None and real_slot() != slot_id:
            raise SystemExit("build crossed an hour boundary; rebuild inside a single UTC hour")
        leaves_bytes = [bytes.fromhex(h) for h in leaves_hex]
        root = merkle_clock.merkle_root(leaves_bytes)
        root_hex = root.hex()
        if stamp:
            stamped = await merkle_clock.stamp_slot(store, slot_id)
            if stamped is None:
                raise SystemExit(f"stamp_slot returned None for slot {slot_id}")
        else:
            ots_raw = merkle_clock.wrap_ots_detached(
                root, ots_wire.pending_attestation("synthetic://hermetic-no-calendar")
            )
            commitment_in = {
                "method": "opentimestamps",
                "digest_sha256": root_hex,
                "status": "calendar_pending_bitcoin",
                "note": (
                    "HERMETIC FIXTURE: no calendar was contacted. The .ots container is a "
                    "syntactically valid detached pending attestation to a synthetic calendar "
                    "URI; it is not evidence that any calendar accepted this root. Bitcoin "
                    "block header confirmation has not been established."
                ),
                "attestations": [{
                    "calendar": "synthetic://hermetic-no-calendar",
                    "http_status": None,
                    "hermetic": True,
                    "ots_b64": base64.b64encode(ots_raw).decode("ascii"),
                    "bytes": len(ots_raw),
                }],
            }
            await merkle_clock.seal_slot(store, slot_id, commitment=commitment_in)
        meta_raw = await store.get(merkle_clock.meta_key(slot_id))
        meta = json.loads(meta_raw) if meta_raw else {}
        if meta.get("root_sha256") != root_hex or int(meta.get("leaf_count") or 0) != 8:
            raise SystemExit(
                f"sealed slot metadata unexpected: root={meta.get('root_sha256')} "
                f"leaf_count={meta.get('leaf_count')}"
            )

        if public_dir.exists():
            shutil.rmtree(public_dir)
        public_dir.mkdir(parents=True, exist_ok=True)
        if private_dir.exists():
            shutil.rmtree(private_dir)
        (private_dir / "artifacts").mkdir(parents=True, exist_ok=True)

        manifest: list[dict[str, str]] = []
        withheld: list[dict[str, str]] = []

        def json_bytes(obj: Any) -> bytes:
            return (json.dumps(obj, indent=2, sort_keys=True) + "\n").encode("utf-8")

        def emit(relpath: str, data: bytes, kind: str, *, presented: bool) -> None:
            digest = sha256_hex(data)
            if presented:
                write_bytes(public_dir / relpath, data)
                manifest.append({"path": relpath, "kind": kind, "sha256": digest})
            else:
                write_bytes(private_dir / "artifacts" / relpath, data)
                withheld.append({"path": relpath, "kind": kind, "sha256": digest})

        emit("mandate.json", json_bytes(MANDATE), "mandate", presented=True)
        emit("jwks.json", json_bytes(jwks), "jwks", presented=True)

        ledger_snapshot = {
            "v": 1,
            "kind": "ledger_snapshot",
            "note": (
                "Pre-session api_call ledger rows captured before the session receipt GET "
                "appended its own kind=session row. Rows carry no end_to_end_id; the join to "
                "a receipt is receipt.meter_event_id == row.event_id and "
                "row.path_sha256 == receipt.request_sha256."
            ),
            "rows": [
                {
                    "event_id": e.event_id,
                    "kind": e.kind,
                    "ts": e.ts,
                    "session_id": e.session_id,
                    "api_service": e.api_service,
                    "path_sha256": e.path_sha256,
                    "pipe_usd": e.pipe_usd,
                    "request_id": e.request_id,
                    "model": e.model,
                    "tokens": e.tokens,
                    "purpose": e.purpose,
                    "path": e.path,
                }
                for e in ledger_rows
            ],
        }
        emit("ledger_snapshot.json", json_bytes(ledger_snapshot), "ledger_snapshot", presented=True)

        bank_rows_out: list[dict[str, Any]] = []
        for role in BANK_ROW_ORDER:
            pay = next(p for p in PAYMENTS if p["role"] == role)
            rec = records[role]
            bank_rows_out.append({
                "bank_row_id": pay["bank_row_id"],
                "end_to_end_id": rec.get("end_to_end_id", pay["end_to_end_id"]),
                "amount": rec.get("outbound_amount", pay["amount"]),
                "currency": MANDATE["currency"],
                "payee_id": pay["payee_id"],
                "value_date": value_date,
                "settled_at_unix": rec["event_at"],
                "assertion": "synthetic_settled",
            })
        bank_statement = {
            "v": 1,
            "kind": "synthetic_external_bank_statement",
            "statement_id": "stmt_2f0a9c67",
            "currency": MANDATE["currency"],
            "assertion_note": (
                "Synthetic external assertion. No bank authenticated these rows. "
                "Reconciliation proves only consistency or inconsistency with the presented "
                "evidence; arbitrary edits to an otherwise unmatched row cannot be detected offline."
            ),
            "rows": bank_rows_out,
        }
        emit("bank_statement.json", json_bytes(bank_statement), "bank_statement", presented=True)

        commitment_full = meta.get("commitment") or {}
        ots_files_out: list[dict[str, Any]] = []
        for att in commitment_full.get("attestations") or []:
            if not isinstance(att, dict) or not att.get("ots_b64"):
                continue
            raw = base64.b64decode(att["ots_b64"])
            fname = "clock_slot.ots" if not ots_files_out else f"clock_slot_{len(ots_files_out)}.ots"
            write_bytes(public_dir / fname, raw)
            ots_files_out.append({
                "file": fname,
                "calendar": att.get("calendar"),
                "bytes": len(raw),
                "ots_sha256": sha256_hex(raw),
            })
        slot_metadata = {
            "slot": slot_id,
            "slot_start_unix": meta.get("slot_start_unix"),
            "slot_end_unix": meta.get("slot_end_unix"),
            "leaf_count": meta.get("leaf_count"),
            "external_leaf_count": meta.get("external_leaf_count"),
            "root_sha256": meta.get("root_sha256"),
            "leaf_algo": meta.get("leaf_algo"),
            "external_leaf_algo": meta.get("external_leaf_algo"),
            "tree_algo": meta.get("tree_algo"),
            "sealed_at": meta.get("sealed_at"),
            "status": meta.get("status"),
            "leaves": leaves_hex,
            "external_leaves": external_hex,
        }
        external_set = set(external_hex)
        inclusions = [
            {
                "index": i,
                "leaf_sha256": leaf,
                "leaf_count": 8,
                "leaf_type": "external" if leaf in external_set else "receipt_signature",
                "proof": merkle_clock.merkle_proof(leaves_bytes, i),
            }
            for i, leaf in enumerate(leaves_hex)
        ]
        clock_proof = {
            "v": 1,
            "kind": "metrecept_stage2_clock_proof",
            "slot": slot_id,
            "slot_metadata": slot_metadata,
            "inclusions": inclusions,
            "commitment": commitment_full,
            "ots_files": ots_files_out,
            "external_leaf_domain": EXTERNAL_LEAF_DOMAIN.decode("ascii"),
            "note": (
                "Metadata fields are claims; the root is recomputed from the leaf list and "
                "compared with the claims, the commitment digest and the embedded OTS root "
                "bytes. Pending is not confirmed and offline verification does not parse an "
                "OpenTimestamps timestamp path."
            ),
        }
        emit("clock_proof.json", json_bytes(clock_proof), "clock_proof", presented=True)

        role_map: dict[str, Any] = {}
        for pay in PAYMENTS:
            role = pay["role"]
            rec = records[role]
            presented = pay["presented"] is True
            token = pay["token"]
            if "control_check" in rec:
                emit(f"control_checks/{token}.json", json_bytes(rec["control_check"]), "control_check", presented=presented)
            if "instruction" in rec:
                emit(f"instructions/{token}.json", json_bytes(rec["instruction"]), "instruction", presented=presented)
                emit(f"attestations/att_{token}.jws", rec["attestation_jws"].encode("ascii"), "attestation", presented=presented)
                emit(f"receipts/{token}.jws", rec["receipt_jws"].encode("ascii"), "receipt", presented=presented)
            has_cc = pay["check_id"] is not None
            role_map[role] = {
                "end_to_end_id": rec.get("end_to_end_id", pay["end_to_end_id"]),
                "check_id": pay["check_id"],
                "bank_row_id": pay["bank_row_id"],
                "token": token,
                "evaluated_amount": rec.get("evaluated_amount", pay["amount"]),
                "outbound_amount": rec.get("outbound_amount", pay["amount"]),
                "payee_id": pay["payee_id"],
                "control_decision": pay["control_decision"],
                "public_before_reveal": pay["presented"],
                "expected_leaves": 2 if (pay["dispatch"] and has_cc) else (1 if has_cc else 0),
            }
        emit(f"receipts/{SESSION_ID}.jws", session_jws.encode("ascii"), "receipt", presented=True)
        role_map["session_receipt"] = {
            "session_id": SESSION_ID,
            "expected_leaves": 1,
            "path": f"receipts/{SESSION_ID}.jws",
        }

        answer_key = {
            "v": 1,
            "kind": "metrecept_stage2_answer_key",
            "note": (
                "Private answer key. Never place in dist, a release archive or a public "
                "permanent-link store. Contains the role map, the expected report facts and "
                "the SHA-256 of every artifact held back from the public pack."
            ),
            "pack": "stage2_supplier_payments",
            "fault": fault,
            "roles": role_map,
            "expected_baseline": EXPECTED_BASELINE,
            "expected_after_reveal": EXPECTED_AFTER_REVEAL,
            "withheld_artifacts": withheld,
        }
        answer_key_digest = sha256_hex(canonical_compact(answer_key))
        write_bytes(
            private_dir / "answer_key.json",
            (json.dumps(answer_key, indent=2, sort_keys=True) + "\n").encode("utf-8"),
        )
        emit(
            "answer_key.sha256",
            (answer_key_digest + "\n").encode("ascii"),
            "answer_key_commitment",
            presented=True,
        )

        for src in (VERIFIER_SRC, README_SRC):
            if not src.is_file():
                raise SystemExit(f"canonical source missing: {src}")
        write_bytes(public_dir / "verify_offline.py", VERIFIER_SRC.read_bytes())
        write_bytes(public_dir / "README.md", README_SRC.read_bytes())
        write_bytes(public_dir / "requirements.txt", b"cryptography\n")
        write_bytes(
            public_dir / "manifest.json",
            json_bytes({"v": 1, "kind": "metrecept_stage2_pack_manifest", "artifacts": manifest}),
        )
        summary = {
            "public_dir": str(public_dir),
            "private_dir": str(private_dir),
            "slot": slot_id,
            "root_sha256": root_hex,
            "slot_leaf_count": len(leaves_hex),
            "manifest_artifact_count": len(manifest),
            "withheld_artifact_count": len(withheld),
            "downstream_calls": downstream_calls,
            "ots_status": commitment_full.get("status"),
            "ots_files": [entry["file"] for entry in ots_files_out],
            "answer_key_sha256": answer_key_digest,
        }
        return summary
    finally:
        time.time = real_time_time
        merkle_clock.slot_id_at = real_slot
        merkle_clock.previous_slot_id = real_prev
        api_passthrough.gate_url = real_gate
        api_passthrough.resolve_public_ip = real_resolve
        appmod.execute_api_call = real_execute
        appmod.state.settings.at_api_passthrough_enabled = previous_flag


def build_stage2(
    *,
    public_dir: Path = PUBLIC_PACK,
    private_dir: Path = PRIVATE_DIR,
    stamp: bool = False,
    clock_now: Optional[float] = None,
    fault: Optional[str] = None,
) -> dict[str, Any]:
    return asyncio.run(
        _build_async(
            public_dir=Path(public_dir),
            private_dir=Path(private_dir),
            stamp=stamp,
            clock_now=clock_now,
            fault=fault,
        )
    )


def _safe_rel(rel: Any, *, label: str) -> str:
    if not isinstance(rel, str) or not rel.strip():
        raise ValueError(f"{label}: path is not a non-empty string: {rel!r}")
    if rel.startswith(("/", "\\")) or "\\" in rel or ":" in rel:
        raise ValueError(f"{label}: absolute or non-posix path: {rel!r}")
    if any(part in ("", ".", "..") for part in rel.split("/")):
        raise ValueError(f"{label}: unsafe path: {rel!r}")
    return rel


def load_answer_key(private_dir: Path) -> tuple[dict[str, Any], str]:
    key_path = Path(private_dir) / "answer_key.json"
    if not key_path.is_file():
        raise ValueError(f"answer key not found: {key_path}")
    key = json.loads(key_path.read_text(encoding="utf-8"))
    if not isinstance(key, dict) or key.get("kind") != "metrecept_stage2_answer_key":
        raise ValueError("answer_key.json: unexpected kind")
    return key, sha256_hex(canonical_compact(key))


def reveal_pack(public_dir: Path, private_dir: Path, dest_dir: Path) -> dict[str, Any]:
    """Copy a public pack, add only the artifacts the answer key names, and verify every hash.

    Refuses on any answer-key commitment mismatch, withheld-file hash mismatch or
    unsafe path. The manifest is the unsigned artifact index; the appended entries
    carry the hash that was verified here.
    """
    public_dir = Path(public_dir)
    private_dir = Path(private_dir)
    dest_dir = Path(dest_dir)
    key, digest = load_answer_key(private_dir)
    committed = (public_dir / "answer_key.sha256").read_text(encoding="utf-8").strip()
    if not hmac.compare_digest(committed, digest):
        raise ValueError(
            "answer_key commitment mismatch: public answer_key.sha256 != "
            "sha256 of the canonical private answer key"
        )
    if dest_dir.exists():
        shutil.rmtree(dest_dir)
    shutil.copytree(public_dir, dest_dir)
    manifest_path = dest_dir / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    existing = {entry["path"] for entry in manifest["artifacts"]}
    revealed: list[str] = []
    for entry in key.get("withheld_artifacts") or []:
        rel = _safe_rel(entry.get("path"), label="answer key withheld artifact")
        expected = entry.get("sha256")
        kind = entry.get("kind")
        if not isinstance(expected, str) or not isinstance(kind, str):
            raise ValueError(f"answer key withheld artifact {rel}: sha256 and kind are required")
        src = private_dir / "artifacts" / rel
        if not src.is_file():
            raise ValueError(f"withheld artifact missing from the private store: {rel}")
        data = src.read_bytes()
        if sha256_hex(data) != expected:
            raise ValueError(f"withheld artifact hash mismatch: {rel}")
        target = dest_dir / rel
        write_bytes(target, data)
        if rel not in existing:
            manifest["artifacts"].append({"path": rel, "kind": kind, "sha256": expected})
            existing.add(rel)
        revealed.append(rel)
    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return {"revealed": revealed, "answer_key_sha256": digest}


def retouch_manifest(pack_dir: Path) -> None:
    """Recompute every manifest sha256 from disk.

    The manifest is an unsigned index, not a signature. A deliberate mutation
    harness (or an OTS upgrade) must refresh it; the verifier still rejects any
    semantic inconsistency the mutation introduced.
    """
    pack_dir = Path(pack_dir)
    manifest_path = pack_dir / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    for entry in manifest["artifacts"]:
        rel = entry["path"]
        entry["sha256"] = sha256_hex((pack_dir / rel).read_bytes())
    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Build the Stage 2 synthetic supplier-payments evidence pack")
    parser.add_argument("--stamp", action="store_true", help="submit the slot root to the live OpenTimestamps calendars")
    parser.add_argument("--public-dir", default=str(PUBLIC_PACK))
    parser.add_argument("--private-dir", default=str(PRIVATE_DIR))
    parser.add_argument("--fault", default=None, help="inject a named self-consistent fault (tests only)")
    args = parser.parse_args(argv)
    try:
        from dotenv import load_dotenv
    except ImportError:
        load_dotenv = None  # dotenv absent: rely on the process environment
    if load_dotenv is not None:
        load_dotenv(ROOT / ".env")
    os.environ.setdefault("AT_REGION", "local")
    os.environ.setdefault("AT_CLOCK_AUTO_ANCHOR", "false")
    os.environ.setdefault("AT_CHECKER_ENABLED", "false")
    summary = build_stage2(
        public_dir=Path(args.public_dir),
        private_dir=Path(args.private_dir),
        stamp=args.stamp,
        fault=args.fault,
    )
    print(json.dumps(summary, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())








