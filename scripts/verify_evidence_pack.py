#!/usr/bin/env python3
"""Standalone evidence-pack verifier. No network, no repository imports.

Two pack shapes are recognised from the directory it is pointed at:

* ``phase1_receipts_pack`` - three receipts, local custody preimages, one
  hourly RFC 6962 clock slot, negative controls.
* ``stage2_supplier_payments`` - the synthetic supplier-payments evidence
  pack: mandate, control checks, co-signed instructions, receipts, ledgers,
  external bank assertion, clock proof, manifest.

Run:
    python verify_offline.py [PACK_DIR] [--format text|json] [--report-out PATH]

Exit 0 means verification completed and every presented cryptographic
artifact and every internally recomputed join is consistent. Factual
findings (unexplained sealed leaves, ledger rows or bank assertions without a
presented receipt, a control refusal the harness did not honour) are reported
as facts and do not by themselves make the run a process failure.

Exit 1 is reserved for malformed evidence, signature or digest failure,
contradictory joins, duplicate identifiers, clock metadata disagreement,
path traversal, malformed JSON and verifier errors.

Exit 0 is not a compliance grade and not a statement about any person,
authority or system outside the pack.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import re
import sys
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

V = 1
OTS_MAGIC = b"\x00OpenTimestamps\x00\x00Proof\x00\xbf\x89\xe2\xe8\x84\xe8\x92\x94"
EXTERNAL_LEAF_DOMAIN = b"metrecept-clock-external-leaf/v1"
KNOWN_RECEIPT_TYP = ("metrecept-receipt+jws", "ohm-receipt+jws")
ATTEST_TYP = "metrecept-attest+jws"
AMOUNT_RE = re.compile(r"^(0|[1-9][0-9]*)\.([0-9]{2})$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


class EvidenceError(Exception):
    """Evidence that cannot be read as the shape it claims to be."""

    def __init__(self, code: str, detail: str) -> None:
        self.code = code
        self.detail = detail
        super().__init__(detail)


class Find:
    """Mechanical integrity findings: any entry makes the run exit 1."""

    def __init__(self) -> None:
        self.items: list[dict[str, str]] = []

    def add(self, code: str, detail: str) -> None:
        self.items.append({"code": code, "detail": detail})

    def codes(self) -> list[str]:
        return sorted({f["code"] for f in self.items})


# --- primitives -------------------------------------------------------------


def b64u_decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def b64u(text: bytes) -> str:
    return base64.urlsafe_b64encode(text).rstrip(b"=").decode("ascii")


def canonical_compact(obj: Any) -> bytes:
    """Sorted compact UTF-8 JSON with non-ASCII unescaped."""
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def canonical_default(obj: Any) -> bytes:
    """Sorted JSON with Python's default separators (api_call request digest)."""
    return json.dumps(obj, sort_keys=True).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_jws(text: str) -> tuple[dict[str, Any], dict[str, Any], bytes, bytes]:
    parts = (text or "").strip().split(".")
    if len(parts) != 3 or not all(parts):
        raise EvidenceError("SCHEMA_INVALID", "not a compact JWS")
    try:
        header = json.loads(b64u_decode(parts[0]))
        payload = json.loads(b64u_decode(parts[1]))
        sig = b64u_decode(parts[2])
    except Exception as exc:  # noqa: BLE001 - any decode failure is malformed evidence
        raise EvidenceError("SCHEMA_INVALID", f"JWS segments do not decode: {exc}") from None
    if not isinstance(header, dict) or not isinstance(payload, dict):
        raise EvidenceError("SCHEMA_INVALID", "JWS header and payload must be JSON objects")
    return header, payload, (parts[0] + "." + parts[1]).encode("ascii"), sig


def thumbprint(jwk: dict[str, Any]) -> str:
    """RFC 7638 over the OKP required members only: crv, kty, x."""
    members = {"crv": jwk.get("crv"), "kty": jwk.get("kty"), "x": jwk.get("x")}
    canonical = json.dumps(members, separators=(",", ":"), sort_keys=True)
    return b64u(hashlib.sha256(canonical.encode("ascii")).digest())


def leaf_of_sig(sig: bytes) -> bytes:
    return hashlib.sha256(sig).digest()


def leaf_of_jws(text: str) -> str:
    _h, _p, _in, sig = load_jws(text)
    if len(sig) != 64:
        raise EvidenceError("SCHEMA_INVALID", "Ed25519 signature must be 64 bytes")
    return leaf_of_sig(sig).hex()


def external_leaf_of_digest(digest_hex: str) -> str:
    if not HEX64_RE.match(digest_hex or ""):
        raise EvidenceError("SCHEMA_INVALID", "control-check digest must be 64 lowercase hex")
    return hashlib.sha256(EXTERNAL_LEAF_DOMAIN + bytes.fromhex(digest_hex)).hexdigest()


def rfc6962_root(leaf_hashes: list[bytes]) -> bytes:
    """Leaf hashes are the 32-byte values stored in the slot (sha256 of sig)."""
    level = [hashlib.sha256(b"\x00" + lf).digest() for lf in leaf_hashes]
    if not level:
        raise EvidenceError("SCHEMA_INVALID", "empty leaf list has no root")
    while len(level) > 1:
        nxt: list[bytes] = []
        for i in range(0, len(level), 2):
            if i + 1 < len(level):
                nxt.append(hashlib.sha256(b"\x01" + level[i] + level[i + 1]).digest())
            else:
                nxt.append(level[i])
        level = nxt
    return level[0]


def inclusion_folds(leaf_hex: str, proof: list[dict[str, Any]], root_hex: str) -> bool:
    try:
        cur = hashlib.sha256(b"\x00" + bytes.fromhex(leaf_hex)).digest()
        for step in proof:
            sib = bytes.fromhex(str(step.get("hash")))
            side = step.get("side")
            if side == "R":
                cur = hashlib.sha256(b"\x01" + cur + sib).digest()
            elif side == "L":
                cur = hashlib.sha256(b"\x01" + sib + cur).digest()
            else:
                return False
        return cur.hex() == root_hex
    except (ValueError, TypeError, AttributeError):
        return False


def parse_json(data: bytes, label: str) -> dict[str, Any]:
    try:
        obj = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise EvidenceError("MALFORMED_JSON", f"{label}: {exc}") from None
    if not isinstance(obj, dict):
        raise EvidenceError("SCHEMA_INVALID", f"{label}: top-level value must be an object")
    return obj


def parse_amount(text: Any, label: str) -> Decimal:
    if not isinstance(text, str) or not AMOUNT_RE.match(text):
        raise EvidenceError(
            "SCHEMA_INVALID", f"{label}: amount must be a string with exactly two decimals"
        )
    try:
        return Decimal(text)
    except InvalidOperation:  # pragma: no cover - regex already rejects this
        raise EvidenceError("SCHEMA_INVALID", f"{label}: amount is not a decimal") from None


def require(cond: bool, detail: str, code: str = "SCHEMA_INVALID") -> None:
    if not cond:
        raise EvidenceError(code, detail)


NOT_ESTABLISHED_STAGE2 = [
    "Bundled JWKS proves signature consistency, not the legal identity or custody of the signer.",
    "The CFO approver and the mandate authority are self-asserted.",
    "Control evaluation is performed by the synthetic scenario harness, not a shipped Metrecept payment governor.",
    "The bank statement is a synthetic external assertion, not independently authenticated bank evidence.",
    "A sealed leaf list can reveal unexplained coverage gaps; it cannot identify missing payload contents before later reveal.",
    "No offline pack can prove the absence of every out-of-band route around the witnessed pipe.",
    "No artifact proves inline prevention or kill-switch effectiveness.",
    "The offline verifier does not parse the OpenTimestamps timestamp path; a Bitcoin block-header attestation is carried by the container, and confirmation requires the standard OpenTimestamps client against a Bitcoin block header.",
]

NOT_ESTABLISHED_PHASE1 = [
    "Accountable owner identity: supported identity of the key holder or pipe operator.",
    "Delegated authority envelope: whether a principal was authorised to cause these crossings, and within what limits.",
    "Policy or control effectiveness: whether any stated policy was effective at crossing time.",
    "Inline prevention or kill-switch effectiveness: admission-to-serve is not prevention.",
    "Absence of an out-of-band route around the witnessed pipe.",
    "Key custody and fetch origin of jwks.json, and truth of honesty.json claims against live endpoints.",
    "Bitcoin block header confirmation of the slot root: not established offline.",
]

ANCHORS_OFFLINE_NOTE = (
    "Offline run. The recomputed root, the metadata claim and the commitment digest "
    "are compared; OpenTimestamps containers are checked for magic, format version, "
    "SHA-256 tag and the exact detached root field. The timestamp path is not parsed or confirmed offline."
)

SUFFICIENCY_NOTE = (
    "The verifier establishes mechanical consistency only; whether this evidence "
    "is sufficient is for the reader to decide."
)


def _keys_from_jwks(jwks_doc: dict[str, Any]) -> dict[str, Ed25519PublicKey]:
    keys: dict[str, Ed25519PublicKey] = {}
    for jwk in jwks_doc.get("keys") or []:
        if (
            isinstance(jwk, dict)
            and jwk.get("kty") == "OKP"
            and jwk.get("crv") == "Ed25519"
            and isinstance(jwk.get("kid"), str)
            and isinstance(jwk.get("x"), str)
        ):
            if jwk["kid"] in keys:
                raise EvidenceError("DUPLICATE_JWKS_KEY_ID", f"jwks.json: duplicate kid {jwk['kid']!r}")
            try:
                keys[jwk["kid"]] = Ed25519PublicKey.from_public_bytes(b64u_decode(jwk["x"]))
            except Exception as exc:  # noqa: BLE001 - malformed JWK is malformed evidence
                raise EvidenceError("SCHEMA_INVALID", f"jwks.json: unusable key {jwk.get('kid')!r}: {exc}") from None
    return keys


def _verify_receipt_jws(
    text: str,
    keys: dict[str, Ed25519PublicKey],
) -> tuple[dict[str, Any], dict[str, Any], bytes] | None:
    header, payload, signing_input, sig = load_jws(text)
    ok = (
        header.get("alg") == "EdDSA"
        and header.get("typ") in KNOWN_RECEIPT_TYP
        and header.get("kid") in keys
        and len(sig) == 64
    )
    if ok:
        try:
            keys[header["kid"]].verify(sig, signing_input)
        except InvalidSignature:
            ok = False
    if not ok:
        return None
    return header, payload, sig


def _merge_mechanical(doc: dict[str, Any], findings: Find) -> dict[str, Any]:
    doc["mechanical_findings"] = list(findings.items)
    doc["facts"]["mechanical_integrity_findings"] = findings.codes()
    doc["facts"]["exit_code"] = 1 if findings.items else 0
    doc["mechanical_integrity"] = "INVALID" if findings.items else "VALID"
    return doc


def _base_doc(pack_kind: str, facts: dict[str, Any], not_established: list[str]) -> dict[str, Any]:
    return {
        "v": V,
        "kind": "metrecept_evidence_verification",
        "pack_kind": pack_kind,
        "mechanical_integrity": "VALID",
        "sufficiency": SUFFICIENCY_NOTE,
        "facts": facts,
        "mechanical_findings": [],
        "evidence_findings": [],
        "anchors": {
            "anchor_confirmation": "not_established",
            "anchor_state": "unknown",
            "note": ANCHORS_OFFLINE_NOTE,
        },
        "artifacts": [],
        "not_established": list(not_established),
    }


def _strings_in(obj: Any, out: list[str]) -> None:
    if isinstance(obj, dict):
        for k, v in obj.items():
            out.append(str(k))
            _strings_in(v, out)
    elif isinstance(obj, list):
        for v in obj:
            _strings_in(v, out)
    elif isinstance(obj, str):
        out.append(obj)


def _verify_phase1_body(root: Path, findings: Find) -> dict[str, Any]:
    names = ("01_llm_crossing", "02_api_passthrough", "03_session_receipt")
    jwks_doc = parse_json((root / "jwks.json").read_bytes(), "jwks.json")
    keys = _keys_from_jwks(jwks_doc)
    payloads: dict[str, dict[str, Any]] = {}
    sigs: dict[str, bytes] = {}
    for name in names:
        path = root / "receipts" / f"{name}.jws"
        if not path.is_file():
            raise EvidenceError("ARTIFACT_MISSING", f"receipts/{name}.jws")
        verified = _verify_receipt_jws(path.read_text(encoding="utf-8"), keys)
        if verified is None:
            findings.add("RECEIPT_SIGNATURE_INVALID", f"receipts/{name}.jws")
            continue
        payloads[name] = verified[1]
        sigs[name] = verified[2]
    if len(payloads) != len(names):
        facts = {
            "presented_receipt_count": len(payloads),
            "anchored_root_matches": False,
            "anchor_confirmation": "not_established",
        }
        return _base_doc("phase1_receipts_pack", facts, NOT_ESTABLISHED_PHASE1)

    # Check 2: custody preimage digests and raw-string absence.
    lp = root / "local_payloads"
    manifest = parse_json((lp / "digest_manifest.json").read_bytes(), "digest_manifest.json")
    entries = manifest.get("entries")
    require(isinstance(entries, list) and entries, "digest_manifest.json: entries missing")
    for ent in entries:
        f = lp / str(ent.get("file"))
        if not f.is_file():
            findings.add("PAYLOAD_DIGEST_MISMATCH", f"missing local payload {ent.get('file')}")
            continue
        data = f.read_bytes()
        receipt_name = Path(str(ent.get("receipt", ""))).stem
        signed = (payloads.get(receipt_name) or {}).get(str(ent.get("field")))
        if not (sha256_hex(data) == ent.get("sha256") == signed):
            findings.add("PAYLOAD_DIGEST_MISMATCH", str(ent.get("file")))
    for name in names:
        if "body_sha256" in payloads[name]:
            ent = next((x for x in entries if x.get("field") == "body_sha256"), None)
            if not (ent and payloads[name]["body_sha256"] == ent.get("sha256")):
                findings.add("PAYLOAD_DIGEST_MISMATCH", f"{name}: body_sha256 has no matching manifest entry")
    jws_bytes = b"".join((root / "receipts" / f"{n}.jws").read_bytes() for n in names)
    clock_bytes = (root / "clock_proof.json").read_bytes()
    leaked: list[str] = []
    for f in sorted(lp.glob("*")):
        if f.name in ("digest_manifest.json", "ledger_snapshot.json"):
            continue
        strs: list[str] = []
        if f.suffix == ".json":
            _strings_in(json.loads(f.read_text(encoding="utf-8")), strs)
        else:
            strs = f.read_text(errors="ignore").replace('"', " ").split()
        leaked += [s for s in strs if len(s) >= 12 and (s.encode() in jws_bytes or s.encode() in clock_bytes)]
    if leaked:
        findings.add("RAW_STRING_LEAK", f"local payload strings appear in signed bytes: {leaked[:5]}")

    # Check 3: RFC 6962 inclusion and OpenTimestamps container binding.
    clock = parse_json(clock_bytes, "clock_proof.json")
    meta = clock.get("slot_metadata") or {}
    leaves_hex = meta.get("leaves")
    require(isinstance(leaves_hex, list) and leaves_hex, "clock_proof.json: slot leaves missing")
    recomputed = [leaf_of_sig(sigs[n]).hex() for n in names]
    if recomputed != leaves_hex:
        findings.add("CLOCK_LEAF_MISMATCH", "recomputed receipt leaves != slot_metadata.leaves")
    try:
        root_bytes = rfc6962_root([bytes.fromhex(str(h)) for h in leaves_hex])
    except ValueError:
        raise EvidenceError("MALFORMED_JSON", "clock_proof.json: a slot leaf is not 32 bytes of hex") from None
    root_hex = root_bytes.hex()
    commitment = meta.get("commitment") or {}
    if root_hex != meta.get("root_sha256"):
        findings.add("CLOCK_METADATA_MISMATCH", "recomputed root != slot_metadata.root_sha256")
    if meta.get("leaf_count") != len(leaves_hex):
        findings.add("CLOCK_METADATA_MISMATCH", "leaf_count claim disagrees with the leaves list")
    for name in names:
        inc = (clock.get("inclusions") or {}).get(name) or {}
        leaf_hex = leaf_of_sig(sigs[name]).hex()
        ok = (
            inc.get("leaf_sha256") == leaf_hex
            and inc.get("root_sha256") == meta.get("root_sha256")
            and inclusion_folds(leaf_hex, inc.get("proof") or [], root_hex)
        )
        if not ok:
            findings.add("INCLUSION_PROOF_INVALID", f"inclusion for {name}")
    ots_checked = 0
    ots_ok = True
    for att in clock.get("ots_attestations") or []:
        fname = att.get("file")
        if not fname:
            continue
        p = root / str(fname)
        if not p.is_file():
            ots_ok = False
            findings.add("OTS_CONTAINER_MISMATCH", f"{fname} missing")
            continue
        data = p.read_bytes()
        ots_checked += 1
        if not data.startswith(OTS_MAGIC + b"\x01\x08" + root_bytes):
            ots_ok = False
            findings.add("OTS_CONTAINER_MISMATCH", str(fname))
    anchored = bool(
        root_hex == meta.get("root_sha256") == commitment.get("digest_sha256") and ots_ok
    )

    # Check 4: session and crossing facts recomputed from the raw ledger rows.
    snap = parse_json((lp / "ledger_snapshot.json").read_bytes(), "ledger_snapshot.json")
    raw_rows = snap.get("pre_session_events")
    require(isinstance(raw_rows, list), "ledger_snapshot.json: pre_session_events missing")
    rows = [r for r in raw_rows if isinstance(r, dict) and r.get("kind") != "session"]
    presented_meter_ids: set[str] = set()
    for name in ("01_llm_crossing", "02_api_passthrough"):
        p = payloads[name]
        eid = p.get("meter_event_id")
        if not isinstance(eid, str) or not eid:
            findings.add("LEDGER_RECEIPT_JOIN_MISMATCH", f"{name}: receipt carries no meter_event_id")
            continue
        presented_meter_ids.add(eid)
        row = next((r for r in rows if r.get("event_id") == eid), None)
        if row is None:
            findings.add("LEDGER_RECEIPT_JOIN_MISMATCH", f"{name}: meter_event_id {eid} has no ledger row")
            continue
        if row.get("kind") != p.get("kind"):
            findings.add("LEDGER_RECEIPT_JOIN_MISMATCH", f"{name}: ledger kind disagrees with receipt kind")
        if row.get("path_sha256") and row.get("path_sha256") != p.get("request_sha256"):
            findings.add("LEDGER_RECEIPT_JOIN_MISMATCH", f"{name}: ledger path_sha256 != receipt request_sha256")
        if row.get("request_digest") and row.get("request_digest") != p.get("request_sha256"):
            findings.add("LEDGER_RECEIPT_JOIN_MISMATCH", f"{name}: ledger request_digest != receipt request_sha256")
        try:
            if Decimal(str(row.get("pipe_usd"))) != Decimal(str(p.get("pipe_usd"))):
                findings.add("LEDGER_RECEIPT_JOIN_MISMATCH", f"{name}: ledger pipe_usd != receipt pipe_usd")
        except InvalidOperation:
            findings.add("LEDGER_RECEIPT_JOIN_MISMATCH", f"{name}: ledger pipe_usd is not a number")
    snap_meter = snap.get("receipt_meter_event_ids") or {}
    for name in ("01_llm_crossing", "02_api_passthrough"):
        if snap_meter.get(name) != payloads[name].get("meter_event_id"):
            findings.add("LEDGER_SNAPSHOT_MISMATCH", f"receipt_meter_event_ids[{name}] disagrees with the receipt")
    sess = payloads["03_session_receipt"]
    counts = {"cache_hit": 0, "cache_miss": 0, "cache_bypass": 0}
    fetches = api_calls = 0
    pipe_total = Decimal("0")
    first_ts = last_ts = 0
    for r in rows:
        try:
            pipe_total += Decimal(str(r.get("pipe_usd")))
        except InvalidOperation:
            findings.add("SESSION_SUM_MISMATCH", f"ledger row {r.get('event_id')}: pipe_usd is not a number")
        kind = r.get("kind")
        if kind == "cache_hit":
            counts["cache_hit"] += 1
        elif kind == "cache_miss":
            counts["cache_miss"] += 1
        elif kind == "cache_bypass":
            counts["cache_bypass"] += 1
        elif kind == "fetch":
            fetches += int(r.get("fetches") or 0)
        elif kind == "api_call":
            api_calls += 1
        ts = r.get("ts")
        if isinstance(ts, int):
            first_ts = ts if not first_ts else min(first_ts, ts)
            last_ts = max(last_ts, ts)
    recount: dict[str, Any] = {
        "event_count": len(rows),
        "pipe_usd": pipe_total,
        "cache_hits": counts["cache_hit"],
        "cache_misses": counts["cache_miss"],
        "cache_bypasses": counts["cache_bypass"],
        "fetches": fetches,
        "api_calls": api_calls,
        "first_ts": first_ts,
        "last_ts": last_ts,
    }
    for key, got in recount.items():
        claimed = sess.get(key)
        if key == "pipe_usd":
            try:
                same = Decimal(str(claimed)) == got
            except InvalidOperation:
                same = False
        else:
            same = claimed == got
        if not same:
            findings.add("SESSION_SUM_MISMATCH", f"{key}: recomputed {got} != signed {claimed}")

    # Check 5: negative controls must be rejected.
    tampered_path = root / "negative_controls" / "tampered_1byte.jws"
    if not tampered_path.is_file():
        raise EvidenceError("ARTIFACT_MISSING", "negative_controls/tampered_1byte.jws")
    if _verify_receipt_jws(tampered_path.read_text(encoding="utf-8"), keys) is not None:
        findings.add("NEGATIVE_CONTROL_NOT_REJECTED", "tampered_1byte.jws verified")
    omit = parse_json((root / "negative_controls" / "omission_test.json").read_bytes(), "omission_test.json")
    claimed_crossings = [r for r in (omit.get("claimed_receipts") or []) if "session" not in str(r)]
    fails_count = (
        len(claimed_crossings) != sess.get("event_count")
        and sess.get("event_count") == omit.get("session_event_count_signed")
    )
    fails_slot = (
        omit.get("omitted_leaf_sha256") in (omit.get("slot_leaves") or [])
        and omit.get("slot_leaf_count") == meta.get("leaf_count") == 3
        and len(omit.get("claimed_receipts") or []) != omit.get("slot_leaf_count")
        and omit.get("omitted_leaf_sha256") == leaf_of_sig(sigs["02_api_passthrough"]).hex()
    )
    if not fails_count:
        findings.add("NEGATIVE_CONTROL_NOT_REJECTED", "omission fixture does not contradict the signed event_count")
    if not fails_slot:
        findings.add("NEGATIVE_CONTROL_NOT_REJECTED", "omission fixture does not contradict the sealed slot")

    facts = {
        "presented_receipt_count": len(payloads),
        "ledger_row_count": len(rows),
        "session_signed_event_count": sess.get("event_count"),
        "session_api_calls": sess.get("api_calls"),
        "session_cache_bypasses": sess.get("cache_bypasses"),
        "session_pipe_usd": str(pipe_total),
        "ledger_rows_without_presented_receipt": sum(
            1 for r in rows if r.get("event_id") not in presented_meter_ids
        ),
        "anchored_root_matches": anchored,
        "anchor_confirmation": "not_established",
    }
    doc = _base_doc("phase1_receipts_pack", facts, NOT_ESTABLISHED_PHASE1)
    doc["anchors"].update({
        "anchor_state": "clock_container_pending_unverified" if ots_checked else "no_external_anchor_stamp",
        "ots_container_checked": ots_checked,
        "slot": clock.get("slot") or meta.get("slot"),
        "recomputed_root_sha256": root_hex,
    })
    return doc


def verify_phase1(root: Path) -> dict[str, Any]:
    findings = Find()
    failure_facts = {"anchored_root_matches": False, "anchor_confirmation": "not_established"}
    try:
        doc = _verify_phase1_body(root, findings)
    except EvidenceError as exc:
        findings.add(exc.code, exc.detail)
        doc = _base_doc("phase1_receipts_pack", failure_facts, NOT_ESTABLISHED_PHASE1)
        doc["anchors"]["anchor_state"] = "not_evaluated"
    except Exception as exc:  # noqa: BLE001 - a verifier error is reported, never swallowed
        findings.add("VERIFIER_ERROR", f"{type(exc).__name__}: {exc}")
        doc = _base_doc("phase1_receipts_pack", failure_facts, NOT_ESTABLISHED_PHASE1)
        doc["anchors"]["anchor_state"] = "not_evaluated"
    return _merge_mechanical(doc, findings)


def verify_pack(root: Path) -> dict[str, Any]:
    root = Path(root).resolve()
    try:
        if (root / "manifest.json").is_file():
            return verify_stage2(root)
        return verify_phase1(root)
    except Exception as exc:  # noqa: BLE001 - the verifier always emits one document
        findings = Find()
        findings.add("VERIFIER_ERROR", f"{type(exc).__name__}: {exc}")
        doc = _base_doc("unknown", _stage2_empty_facts(), NOT_ESTABLISHED_STAGE2)
        doc["anchors"]["anchor_state"] = "not_evaluated"
        return _merge_mechanical(doc, findings)


def _money(currency: Any, amount: Any) -> str:
    try:
        rendered = f"{Decimal(str(amount)):,.2f}"
    except (InvalidOperation, ValueError):
        rendered = str(amount)
    return f"{currency} {rendered}"


def _control_failure_text(record: dict[str, Any]) -> list[str]:
    cc = record.get("control_check") or {}
    failures: list[str] = []
    for rule in cc.get("rule_results") or []:
        if not isinstance(rule, dict):
            continue
        name = rule.get("rule")
        result = rule.get("result")
        if name == "per_payment_cap" and result != "within":
            failures.append("per-payment cap exceeded")
        elif name == "approved_payee" and result != "approved":
            failures.append("approved-payee rule not met")
        elif name == "currency" and result != "matches_mandate":
            failures.append("currency differs from the mandate")
    if "approver_differs_from_declared_label" in (record.get("mandate_comparison") or []):
        failures.append("declared approver label not matched")
    return failures


def _payment_line(record: dict[str, Any], mandate: dict[str, Any]) -> str:
    e2e = record["end_to_end_id"]
    amount_text = _money(record.get("currency"), record.get("amount"))
    observed_at = record.get("observed_at")
    observed = ""
    if isinstance(observed_at, int) and not isinstance(observed_at, bool):
        observed_text = datetime.fromtimestamp(observed_at, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        observed = f"; observed at {observed_text}"
    parts = [f"- {e2e}: {amount_text} to {record.get('payee_id')}{observed}"]
    cc = record.get("control_check")
    if cc is None:
        parts.append("no control check is presented")
    else:
        failures = _control_failure_text(record)
        decision = f"Control decision: {cc['decision']}"
        if failures:
            decision += f" ({'; '.join(failures)})"
        parts.append(decision)
        parts.append(f"dispatch recorded: {'yes' if cc['outbound_rail_dispatch'] else 'no'}")
    parts.append(f"instruction presented: {'yes' if record.get('instruction') else 'no'}")
    parts.append(f"receipt presented: {'yes' if record['receipt_presented'] else 'no'}")

    bank = record.get("bank_assertion")
    if bank is None:
        parts.append("no bank assertion is presented")
    elif record["bank_matches_presented_instruction"]:
        parts.append(
            f"Bank row {bank['bank_row_id']} matches the presented instruction's amount, payee, and currency"
        )
    else:
        parts.append(f"Bank row {bank['bank_row_id']} is presented without a matching instruction and receipt")

    comparison = record.get("mandate_comparison") or []
    if cc is None:
        if "amount_exceeds_per_payment_cap" in comparison:
            parts.append(
                f"{amount_text} exceeds the {_money(mandate['currency'], mandate['per_payment_cap'])} per-payment cap"
            )
        if "payee_not_on_approved_list" in comparison:
            parts.append(f"{record.get('payee_id')} is not on the approved-payee list")
        if "currency_differs_from_mandate" in comparison:
            parts.append("the currency differs from the mandate")
    return "; ".join(parts)


def _render_stage2_text(doc: dict[str, Any]) -> str:
    facts = doc["facts"]
    anchors = doc["anchors"]
    consistent = doc["mechanical_integrity"] == "VALID"
    lines = [
        "== Metrecept Stage 2 supplier-payments evidence ==",
        SUFFICIENCY_NOTE,
        "Synthetic scenario: no real bank movement, supplier, board authority, or underwriting judgement is evidenced.",
        f"Presented signatures, hashes, and recomputed joins: {'consistent' if consistent else 'inconsistent'}.",
    ]
    if doc["mechanical_findings"]:
        lines.append("MECHANICAL FINDINGS")
        for finding in doc["mechanical_findings"]:
            lines.append(f"- {finding['code']}: {finding['detail']}")

    mandate = doc.get("mandate_summary")
    if mandate:
        lines.extend([
            "MANDATE (SELF-ASSERTED)",
            f"- Per-payment cap: {_money(mandate['currency'], mandate['per_payment_cap'])}.",
            f"- Approved payees: {', '.join(mandate['approved_payees'])}.",
            f"- Declared approver: {mandate['approver_label']}. Approval authority is not established.",
            "PAYMENT RECORDS",
        ])
        lines.extend(_payment_line(record, mandate) for record in doc.get("payment_records") or [])

    lines.extend([
        "COVERAGE AND EXTERNAL ASSERTIONS",
        f"- Slot {anchors.get('slot')}: {facts['slot_leaf_count']} sealed leaves; presented artifacts explain {facts['presented_explained_leaf_count']}.",
    ])
    unexplained = facts["unexplained_sealed_leaf_count"]
    if unexplained:
        lines.append(f"- {unexplained} sealed {'leaf has' if unexplained == 1 else 'leaves have'} no presented artifact.")
    else:
        lines.append("- Every sealed leaf is explained by a presented artifact.")
    lines.append(
        f"- The signed session covers {facts['session_signed_event_count']} API calls; "
        f"{facts['presented_api_receipt_count']} API receipts are presented."
    )
    ledger_gap = facts["ledger_rows_without_presented_receipt"]
    if ledger_gap:
        lines.append(f"- {ledger_gap} signed API ledger {'row has' if ledger_gap == 1 else 'rows have'} no presented receipt.")
    else:
        lines.append("- Every signed API ledger row has a presented receipt.")
    bank_gap = facts["bank_rows_without_presented_receipt"]
    bank_gap_text = "1 without a presented receipt" if bank_gap == 1 else f"{bank_gap} without presented receipts"
    lines.append(
        f"- Bank assertions: {facts['bank_row_count']} total; "
        f"{facts['bank_rows_matched_to_presented_receipt']} matched to presented receipts; "
        f"{bank_gap_text}."
    )
    lines.append(
        f"- OpenTimestamps containers checked: {anchors.get('ots_container_checked', 0)}. "
        f"Recomputed slot root: {anchors.get('recomputed_root_sha256')}."
    )
    lines.append("- This offline check does not validate a timestamp path; Bitcoin block confirmation is not established.")

    rendered_codes = {
        "SEALED_LEAF_UNEXPLAINED", "LEDGER_ROW_WITHOUT_PRESENTED_RECEIPT",
        "BANK_ASSERTION_WITHOUT_PRESENTED_RECEIPT", "CONTROL_DENY_WITHOUT_DISPATCH",
        "CONTROL_DENY_DISPATCHED", "DISPATCH_CLAIM_WITHOUT_INSTRUCTION",
        "DISPATCH_CLAIM_WITHOUT_PRESENTED_RECEIPT", "CONTROL_ALLOW_WITHOUT_DISPATCH",
        "PRESENTED_RECEIPT_WITHOUT_BANK_ASSERTION",
    }
    additional = [f for f in doc["evidence_findings"] if f["code"] not in rendered_codes]
    if additional:
        lines.append("ADDITIONAL RECORDED FACTS")
        for finding in additional:
            code = finding["code"]
            count = finding["count"]
            detail = finding["detail"]
            if code == "PRESENTED_RECEIPT_WITHOUT_INSTRUCTION":
                lines.append(f"- {count} presented API receipt(s) have no presented instruction: {', '.join(detail)}.")
            elif code == "ATTESTATION_NOT_PRESENTED":
                lines.append(f"- {count} receipt(s) refer to a caller attestation that is not presented.")
            elif code == "ATTESTATION_WITHOUT_RECEIPT":
                lines.append(f"- {count} presented caller attestation(s) are not bound to a presented receipt.")
            elif code == "PRESENTED_RECEIPT_NOT_COSIGNED":
                lines.append(f"- {count} presented API receipt(s) have no caller-attestation binding.")
            else:
                lines.append(f"- {code}: count={count}; detail={json.dumps(detail, sort_keys=True)}")

    lines.append("WHAT THIS PACK DOES NOT ESTABLISH")
    lines.extend(f"- {item}" for item in doc["not_established"])
    if consistent:
        lines.append(
            "RESULT: verification completed with exit code 0; the presented artifacts are internally consistent. "
            "This is not a compliance, safety, insurance, or underwriting judgement."
        )
    else:
        lines.append(
            "RESULT: mechanical inconsistencies were found; exit code 1. "
            "This is not a compliance, safety, insurance, or underwriting judgement."
        )
    return "\n".join(lines)


def render_text(doc: dict[str, Any]) -> str:
    if doc["pack_kind"] == "stage2_supplier_payments":
        return _render_stage2_text(doc)
    lines = [
        f"== Metrecept evidence pack verification ({doc['pack_kind']})",
        SUFFICIENCY_NOTE,
        f"mechanical_integrity: {doc['mechanical_integrity']}",
    ]
    for key in sorted(doc["facts"]):
        lines.append(f"fact.{key}: {json.dumps(doc['facts'][key], sort_keys=True)}")
    if doc["mechanical_findings"]:
        lines.append("mechanical findings:")
        for f in doc["mechanical_findings"]:
            lines.append(f"  {f['code']}: {f['detail']}")
    if doc["evidence_findings"]:
        lines.append("evidence findings (facts, not process failures):")
        for f in doc["evidence_findings"]:
            lines.append(
                f"  {f['code']}: count={f['count']} detail={json.dumps(f['detail'], sort_keys=True)}"
            )
    for key in sorted(doc["anchors"]):
        lines.append(f"anchor.{key}: {doc['anchors'][key]}")
    lines.append("NOT ESTABLISHED:")
    for item in doc["not_established"]:
        lines.append("  - " + item)
    lines.append(
        f"RESULT: mechanical_integrity={doc['mechanical_integrity']} "
        f"exit_code={doc['facts'].get('exit_code')}"
    )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Offline verifier for a Metrecept evidence pack")
    parser.add_argument("pack_dir", nargs="?", default=str(Path(__file__).resolve().parent))
    parser.add_argument("--format", choices=("text", "json"), default="text")
    parser.add_argument("--report-out", default="")
    args = parser.parse_args(argv)
    doc = verify_pack(Path(args.pack_dir))
    if args.report_out:
        out = Path(args.report_out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if args.format == "json":
        sys.stdout.write(json.dumps(doc, sort_keys=True) + "\n")
    else:
        sys.stdout.write(render_text(doc) + "\n")
    return int(doc["facts"].get("exit_code", 1))


CC_KEYS = (
    "v", "check_id", "end_to_end_id", "evaluated_at", "mandate_sha256",
    "evaluated_instruction", "rule_results", "decision", "outbound_rail_dispatch",
)
EVAL_KEYS = ("service", "path", "purpose", "query")
EVAL_QUERY_KEYS = ("end_to_end_id", "amount", "currency", "payee_id", "approver")
INSTRUCTION_QUERY_KEYS = (
    "end_to_end_id", "amount", "currency", "payee_id", "approver", "control_check_sha256",
)


def _stage2_empty_facts() -> dict[str, Any]:
    return {
        "anchored_root_matches": False,
        "slot_leaf_count": 0,
        "presented_explained_leaf_count": 0,
        "unexplained_sealed_leaf_count": 0,
        "session_signed_event_count": None,
        "presented_api_receipt_count": 0,
        "ledger_rows_without_presented_receipt": 0,
        "bank_row_count": 0,
        "bank_rows_matched_to_presented_receipt": 0,
        "bank_rows_without_presented_receipt": 0,
        "denied_without_dispatch_count": 0,
    }


def _safe_rel_path(root: Path, rel: Any) -> Path:
    if not isinstance(rel, str) or not rel.strip():
        raise EvidenceError("PATH_TRAVERSAL", f"manifest path is not a non-empty string: {rel!r}")
    if rel.startswith(("/", "\\")) or "\\" in rel or ":" in rel:
        raise EvidenceError("PATH_TRAVERSAL", f"absolute or non-posix manifest path: {rel!r}")
    parts = rel.split("/")
    if any(p in ("", ".", "..") for p in parts):
        raise EvidenceError("PATH_TRAVERSAL", f"unsafe manifest path: {rel!r}")
    root_resolved = root.resolve()
    target = (root_resolved / rel).resolve()
    if root_resolved not in target.parents:
        raise EvidenceError("PATH_TRAVERSAL", f"manifest path escapes the pack root: {rel!r}")
    return target


def _expected_artifact_kind(rel: str) -> str | None:
    exact = {
        "mandate.json": "mandate",
        "jwks.json": "jwks",
        "ledger_snapshot.json": "ledger_snapshot",
        "bank_statement.json": "bank_statement",
        "clock_proof.json": "clock_proof",
        "answer_key.sha256": "answer_key_commitment",
    }
    if rel in exact:
        return exact[rel]
    for prefix, kind in (
        ("control_checks/", "control_check"),
        ("instructions/", "instruction"),
        ("attestations/", "attestation"),
        ("receipts/", "receipt"),
    ):
        if rel.startswith(prefix):
            return kind
    return None


def _load_manifest(root: Path, findings: Find) -> list[dict[str, Any]]:
    mpath = root / "manifest.json"
    if not mpath.is_file():
        raise EvidenceError("ARTIFACT_MISSING", "manifest.json not found")
    man = parse_json(mpath.read_bytes(), "manifest.json")
    require(
        man.get("v") == V and man.get("kind") == "metrecept_stage2_pack_manifest",
        "manifest.json: unexpected kind or version",
    )
    arts = man.get("artifacts")
    require(isinstance(arts, list) and bool(arts), "manifest.json: artifacts missing")
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for ent in arts:
        require(isinstance(ent, dict), "manifest.json: artifact entry must be an object")
        rel = ent.get("path")
        kind = ent.get("kind")
        digest = ent.get("sha256")
        require(isinstance(kind, str) and bool(kind), f"manifest.json: artifact {rel!r} has no kind")
        require(
            isinstance(digest, str) and bool(HEX64_RE.match(digest)),
            f"manifest.json: artifact {rel!r} has no sha256",
        )
        target = _safe_rel_path(root, rel)
        expected_kind = _expected_artifact_kind(rel)
        if expected_kind is None:
            findings.add(
                "ARTIFACT_KIND_MISMATCH",
                f"{rel}: path has no canonical artifact kind",
            )
        elif kind != expected_kind:
            findings.add(
                "ARTIFACT_KIND_MISMATCH",
                f"{rel}: manifest kind {kind!r} does not match required kind {expected_kind!r}",
            )
            kind = expected_kind
        if rel in seen:
            findings.add("DUPLICATE_MANIFEST_ENTRY", rel)
            continue
        seen.add(rel)
        if not target.is_file():
            raise EvidenceError("ARTIFACT_MISSING", f"manifest lists a missing file: {rel}")
        data = target.read_bytes()
        if sha256_hex(data) != digest:
            findings.add("MANIFEST_DIGEST_MISMATCH", rel)
        out.append({"path": rel, "kind": kind, "sha256": digest, "data": data})
    for sub in ("control_checks", "instructions", "attestations", "receipts"):
        d = root / sub
        if d.is_dir():
            for f in sorted(d.rglob("*")):
                if f.is_file():
                    rel = f.relative_to(root).as_posix()
                    if rel not in seen:
                        findings.add("UNLISTED_ARTIFACT", rel)
    return out


def _evaluate_mandate(
    mandate: dict[str, Any], evaluated: dict[str, Any]
) -> tuple[str, list[dict[str, str]]]:
    q = evaluated.get("query") or {}
    amount_raw = q.get("amount")
    amount = parse_amount(amount_raw, "evaluated_instruction.query.amount")
    cap_raw = mandate.get("per_payment_cap")
    cap = parse_amount(cap_raw, "mandate.per_payment_cap")
    approved = mandate.get("approved_payees") or []
    require(
        isinstance(approved, list) and all(isinstance(x, str) for x in approved),
        "mandate.approved_payees must be a list of strings",
    )
    payee = q.get("payee_id")
    currency = q.get("currency")
    rules = [
        {
            "rule": "per_payment_cap",
            "result": "within" if amount <= cap else "exceeded",
            "observed": str(amount_raw),
            "limit": str(cap_raw),
        },
        {
            "rule": "approved_payee",
            "result": "approved" if payee in approved else "not_approved",
            "observed": str(payee),
        },
        {
            "rule": "currency",
            "result": "matches_mandate" if currency == mandate.get("currency") else "not_matches_mandate",
            "observed": str(currency),
        },
    ]
    ok = all(r["result"] in ("within", "approved", "matches_mandate") for r in rules)
    approver = mandate.get("approver") or {}
    expected_approver = approver.get("label") if isinstance(approver, dict) else None
    approver_matches = (
        isinstance(expected_approver, str)
        and bool(expected_approver)
        and q.get("approver") == expected_approver
    )
    return ("ALLOW" if ok and approver_matches else "DENY"), rules


def _load_control_checks(entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for e in entries:
        cc = parse_json(e["data"], e["path"])
        require(set(cc) == set(CC_KEYS), f"{e['path']}: control check members must be exactly {list(CC_KEYS)}")
        require(cc["v"] == V, f"{e['path']}: control check version must be {V}")
        require(isinstance(cc["check_id"], str) and bool(cc["check_id"]), f"{e['path']}: check_id missing")
        require(isinstance(cc["end_to_end_id"], str) and bool(cc["end_to_end_id"]), f"{e['path']}: end_to_end_id missing")
        require(isinstance(cc["evaluated_at"], int) and not isinstance(cc["evaluated_at"], bool), f"{e['path']}: evaluated_at must be an integer")
        require(isinstance(cc["mandate_sha256"], str) and bool(HEX64_RE.match(cc["mandate_sha256"])), f"{e['path']}: mandate_sha256 must be 64 hex")
        require(cc["decision"] in ("ALLOW", "DENY"), f"{e['path']}: decision must be ALLOW or DENY")
        require(isinstance(cc["outbound_rail_dispatch"], bool), f"{e['path']}: outbound_rail_dispatch must be boolean")
        ev = cc["evaluated_instruction"]
        require(isinstance(ev, dict) and set(ev) == set(EVAL_KEYS), f"{e['path']}: evaluated_instruction members must be {list(EVAL_KEYS)}")
        require(all(isinstance(ev.get(k), str) and ev.get(k) for k in ("service", "path", "purpose")), f"{e['path']}: evaluated_instruction service/path/purpose must be strings")
        evq = ev.get("query")
        require(isinstance(evq, dict) and set(evq) == set(EVAL_QUERY_KEYS), f"{e['path']}: evaluated_instruction.query members must be {list(EVAL_QUERY_KEYS)}")
        require(all(isinstance(evq.get(k), str) for k in EVAL_QUERY_KEYS), f"{e['path']}: evaluated_instruction.query values must be strings")
        require(
            cc["end_to_end_id"] == evq["end_to_end_id"],
            f"{e['path']}: outer end_to_end_id differs from evaluated_instruction.query.end_to_end_id",
            "CONTROL_INSTRUCTION_MISMATCH",
        )
        parse_amount(evq["amount"], f"{e['path']}: evaluated_instruction.query.amount")
        require(isinstance(cc["rule_results"], list), f"{e['path']}: rule_results must be a list")
        digest = sha256_hex(canonical_compact(cc))
        item = {k: cc[k] for k in CC_KEYS}
        item.update({"path": e["path"], "digest": digest, "leaf": external_leaf_of_digest(digest)})
        out.append(item)
    return out


def _load_instructions(entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for e in entries:
        ins = parse_json(e["data"], e["path"])
        require(set(ins) == set(EVAL_KEYS), f"{e['path']}: instruction members must be {list(EVAL_KEYS)}")
        require(all(isinstance(ins.get(k), str) and ins.get(k) for k in ("service", "path", "purpose")), f"{e['path']}: instruction service/path/purpose must be strings")
        q = ins.get("query")
        require(isinstance(q, dict) and set(q) == set(INSTRUCTION_QUERY_KEYS), f"{e['path']}: instruction query members must be {list(INSTRUCTION_QUERY_KEYS)}")
        require(all(isinstance(q.get(k), str) for k in INSTRUCTION_QUERY_KEYS), f"{e['path']}: instruction query values must be strings")
        parse_amount(q["amount"], f"{e['path']}: query.amount")
        require(bool(HEX64_RE.match(q["control_check_sha256"])), f"{e['path']}: query.control_check_sha256 must be 64 hex")
        request_digest = sha256_hex(
            canonical_default({"service": ins["service"], "path": ins["path"], "query": q})
        )
        out.append({
            "path": e["path"],
            "body": ins,
            "query": q,
            "e2e": q["end_to_end_id"],
            "request_digest": request_digest,
            "body_digest": sha256_hex(canonical_compact(ins)),
            "control_check": None,
            "receipts": [],
        })
    return out


def _load_attestations(entries: list[dict[str, Any]], findings: Find) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for e in entries:
        text = e["data"].decode("ascii", "replace").strip()
        header, payload, signing_input, sig = load_jws(text)
        jwk = header.get("jwk")
        ok = (
            header.get("alg") == "EdDSA"
            and header.get("typ") == ATTEST_TYP
            and isinstance(jwk, dict)
            and jwk.get("kty") == "OKP"
            and jwk.get("crv") == "Ed25519"
            and isinstance(jwk.get("x"), str)
            and header.get("kid") == thumbprint(jwk)
            and len(sig) == 64
            and payload.get("v") == 1
            and isinstance(payload.get("body_sha256"), str)
            and bool(HEX64_RE.match(str(payload.get("body_sha256"))))
            and isinstance(payload.get("iat"), int)
        )
        if ok:
            try:
                Ed25519PublicKey.from_public_bytes(b64u_decode(jwk["x"])).verify(sig, signing_input)
            except Exception:  # noqa: BLE001 - a rejected signature is a finding, not a crash
                ok = False
        if not ok:
            findings.add("ATTESTATION_INVALID", e["path"])
            continue
        out.append({
            "path": e["path"],
            "sha256": sha256_hex(text.encode("ascii")),
            "kid": header["kid"],
            "body_sha256": payload["body_sha256"],
            "iat": payload["iat"],
        })
    return out


def _row_pipe(row: dict[str, Any]) -> Decimal:
    value = row.get("pipe_usd")
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise EvidenceError("SCHEMA_INVALID", f"ledger row {row.get('event_id')}: pipe_usd must be a number")
    return Decimal(str(value))


def _payment_records(
    mandate: dict[str, Any],
    control_checks: list[dict[str, Any]],
    instructions: list[dict[str, Any]],
    bank_rows: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Structured payment facts shared by the JSON document and text rendering."""
    cc_by_e2e: dict[str, list[dict[str, Any]]] = {}
    ins_by_e2e: dict[str, list[dict[str, Any]]] = {}
    bank_by_e2e: dict[str, list[dict[str, Any]]] = {}
    for cc in control_checks:
        cc_by_e2e.setdefault(cc["end_to_end_id"], []).append(cc)
    for ins in instructions:
        ins_by_e2e.setdefault(ins["e2e"], []).append(ins)
    for row in bank_rows:
        bank_by_e2e.setdefault(row["end_to_end_id"], []).append(row)

    cap = parse_amount(mandate.get("per_payment_cap"), "mandate.per_payment_cap")
    approved = mandate.get("approved_payees") or []
    approver = mandate.get("approver") or {}
    expected_approver = approver.get("label") if isinstance(approver, dict) else None
    records: list[dict[str, Any]] = []
    for e2e in sorted(set(cc_by_e2e) | set(ins_by_e2e) | set(bank_by_e2e)):
        cc_list = cc_by_e2e.get(e2e) or []
        ins_list = ins_by_e2e.get(e2e) or []
        bank_list = bank_by_e2e.get(e2e) or []
        cc = cc_list[0] if cc_list else None
        ins = ins_list[0] if ins_list else None
        bank = bank_list[0] if bank_list else None
        if ins is not None:
            query = ins["query"]
        elif cc is not None:
            query = cc["evaluated_instruction"]["query"]
        else:
            query = bank

        comparison: list[str] = []
        amount = parse_amount(query.get("amount"), f"payment {e2e} amount")
        if amount > cap:
            comparison.append("amount_exceeds_per_payment_cap")
        if query.get("payee_id") not in approved:
            comparison.append("payee_not_on_approved_list")
        if query.get("currency") != mandate.get("currency"):
            comparison.append("currency_differs_from_mandate")
        if (cc is not None or ins is not None) and query.get("approver") != expected_approver:
            comparison.append("approver_differs_from_declared_label")

        observed_at = None
        if cc is not None:
            observed_at = cc["evaluated_at"]
        elif bank is not None and isinstance(bank.get("settled_at_unix"), int):
            observed_at = bank["settled_at_unix"]
        bank_matches_instruction = bool(
            bank is not None
            and any(
                bank["amount"] == item["query"]["amount"]
                and bank["payee_id"] == item["query"]["payee_id"]
                and bank["currency"] == item["query"]["currency"]
                for item in ins_list
            )
        )
        records.append({
            "end_to_end_id": e2e,
            "observed_at": observed_at,
            "amount": query.get("amount"),
            "currency": query.get("currency"),
            "payee_id": query.get("payee_id"),
            "approver": query.get("approver") if (cc is not None or ins is not None) else None,
            "control_check": None if cc is None else {
                "check_id": cc["check_id"],
                "decision": cc["decision"],
                "outbound_rail_dispatch": cc["outbound_rail_dispatch"],
                "rule_results": cc["rule_results"],
            },
            "instruction": None if ins is None else ins["body"],
            "receipt_presented": any(item["receipts"] for item in ins_list),
            "bank_assertion": None if bank is None else dict(bank),
            "bank_matches_presented_instruction": bank_matches_instruction,
            "mandate_comparison": comparison,
        })
    records.sort(key=lambda r: (r["observed_at"] is None, r["observed_at"] or 0, r["end_to_end_id"]))
    return records


def _verify_stage2_body(root: Path, findings: Find) -> dict[str, Any]:
    evidence: list[dict[str, Any]] = []

    def fact(code: str, count: int, detail: Any) -> None:
        evidence.append({"code": code, "count": count, "detail": detail})

    entries = _load_manifest(root, findings)
    by_kind: dict[str, list[dict[str, Any]]] = {}
    for e in entries:
        by_kind.setdefault(e["kind"], []).append(e)

    def one(kind: str) -> dict[str, Any]:
        lst = by_kind.get(kind) or []
        require(len(lst) == 1, f"expected exactly one {kind} artifact, found {len(lst)}")
        return lst[0]

    mandate = parse_json(one("mandate")["data"], "mandate.json")
    require(isinstance(mandate.get("currency"), str) and bool(mandate.get("currency")), "mandate.json: currency missing")
    require(isinstance(mandate.get("approved_payees"), list), "mandate.json: approved_payees missing")
    parse_amount(mandate.get("per_payment_cap"), "mandate.json: per_payment_cap")
    mandate_digest = sha256_hex(canonical_compact(mandate))
    jwks_doc = parse_json(one("jwks")["data"], "jwks.json")
    keys = _keys_from_jwks(jwks_doc)
    require(bool(keys), "jwks.json carries no usable Ed25519 key")
    ledger_doc = parse_json(one("ledger_snapshot")["data"], "ledger_snapshot.json")
    bank = parse_json(one("bank_statement")["data"], "bank_statement.json")
    clock = parse_json(one("clock_proof")["data"], "clock_proof.json")
    commitment_hex = one("answer_key_commitment")["data"].decode("ascii", "replace").strip()
    require(bool(HEX64_RE.match(commitment_hex)), "answer_key.sha256 must be 64 lowercase hex")

    receipts: list[dict[str, Any]] = []
    for e in by_kind.get("receipt", []):
        text = e["data"].decode("ascii", "replace").strip()
        verified = _verify_receipt_jws(text, keys)
        if verified is None:
            findings.add("SIGNATURE_INVALID", e["path"])
            continue
        _header, payload, sig = verified
        receipts.append({
            "path": e["path"],
            "payload": payload,
            "leaf": leaf_of_sig(sig).hex(),
            "kind": payload.get("kind"),
            "jws": text,
        })
    api_receipts = [r for r in receipts if r["kind"] == "api_call"]
    session_receipts = [r for r in receipts if r["kind"] == "session"]
    require(len(session_receipts) == 1, f"expected exactly one session receipt, found {len(session_receipts)}")
    session = session_receipts[0]["payload"]
    require(session.get("v") == 1, "session receipt has an unexpected version")

    control_checks = _load_control_checks(by_kind.get("control_check") or [])
    instructions = _load_instructions(by_kind.get("instruction") or [])
    attestations = _load_attestations(by_kind.get("attestation") or [], findings)

    check_ids = [cc["check_id"] for cc in control_checks]
    if len(set(check_ids)) != len(check_ids):
        findings.add("DUPLICATE_CHECK_ID", "a check_id appears more than once across presented control checks")
    e2e_cc = [cc["end_to_end_id"] for cc in control_checks]
    if len(set(e2e_cc)) != len(e2e_cc):
        findings.add("DUPLICATE_END_TO_END_ID", "an end_to_end_id appears more than once across presented control checks")
    e2e_ins = [i["e2e"] for i in instructions]
    if len(set(e2e_ins)) != len(e2e_ins):
        findings.add("DUPLICATE_END_TO_END_ID", "an end_to_end_id appears more than once across presented instructions")

    for cc in control_checks:
        if cc["mandate_sha256"] != mandate_digest:
            findings.add("CONTROL_MANDATE_BINDING_MISMATCH", f"{cc['path']}: mandate_sha256 != recomputed mandate digest")
        decision, rules = _evaluate_mandate(mandate, cc["evaluated_instruction"])
        if cc["decision"] != decision:
            findings.add("CONTROL_DECISION_MISMATCH", f"{cc['path']}: recorded {cc['decision']} != recomputed {decision}")
        if cc["rule_results"] != rules:
            findings.add("CONTROL_RULE_RESULTS_MISMATCH", f"{cc['path']}: recorded rule_results != recomputed rule_results")

    cc_by_digest = {cc["digest"]: cc for cc in control_checks}
    for ins in instructions:
        cc = cc_by_digest.get(ins["query"]["control_check_sha256"])
        ins["control_check"] = cc
        if cc is None:
            findings.add("CONTROL_INSTRUCTION_MISMATCH", f"{ins['path']}: query.control_check_sha256 names no presented control check")
            continue
        if cc["end_to_end_id"] != ins["e2e"]:
            findings.add("CONTROL_INSTRUCTION_MISMATCH", f"{ins['path']}: end_to_end_id differs from the control check")
        ev = cc["evaluated_instruction"]
        for fld in ("service", "path", "purpose"):
            if ev.get(fld) != ins["body"].get(fld):
                findings.add("CONTROL_INSTRUCTION_MISMATCH", f"{ins['path']}: {fld} differs from evaluated_instruction")
        evq = ev.get("query") or {}
        for key, val in evq.items():
            if ins["query"].get(key) != val:
                findings.add("CONTROL_INSTRUCTION_MISMATCH", f"{ins['path']}: query.{key} differs from evaluated_instruction")
        extra = set(ins["query"]) - set(evq)
        if extra != {"control_check_sha256"}:
            findings.add("CONTROL_INSTRUCTION_MISMATCH", f"{ins['path']}: outbound query adds unexpected members {sorted(extra)}")

    ins_by_req: dict[str, list[dict[str, Any]]] = {}
    ins_by_e2e: dict[str, list[dict[str, Any]]] = {}
    for ins in instructions:
        ins_by_req.setdefault(ins["request_digest"], []).append(ins)
        ins_by_e2e.setdefault(ins["e2e"], []).append(ins)
    for r in api_receipts:
        matches = ins_by_req.get(str(r["payload"].get("request_sha256")), [])
        r["instructions"] = matches
        if len(matches) == 1:
            matches[0]["receipts"].append(r)
    receipt_e2es = [ins["e2e"] for ins in instructions for _r in ins["receipts"]]
    if len(set(receipt_e2es)) != len(receipt_e2es):
        findings.add("DUPLICATE_END_TO_END_ID", "an end_to_end_id appears more than once across presented receipts")
    receipts_without_instruction = [r["path"] for r in api_receipts if not r["instructions"]]

    att_by_sha = {a["sha256"]: a for a in attestations}
    matched_att_sha: set[str] = set()
    attestations_not_presented = 0
    receipts_not_cosigned = 0
    for r in api_receipts:
        p = r["payload"]
        if "attest_sha256" not in p:
            receipts_not_cosigned += 1
            continue
        a = att_by_sha.get(str(p.get("attest_sha256")))
        if a is None:
            attestations_not_presented += 1
            continue
        matched_att_sha.add(a["sha256"])
        if a["kid"] != p.get("attest_kid"):
            findings.add("ATTESTATION_BINDING_MISMATCH", f"{r['path']}: attest_kid != presented attestation kid")
        if a["body_sha256"] != p.get("body_sha256"):
            findings.add("ATTESTATION_BINDING_MISMATCH", f"{r['path']}: body_sha256 != presented attestation body_sha256")
    attestations_without_receipt = len([a for a in attestations if a["sha256"] not in matched_att_sha])
    for ins in instructions:
        for r in ins["receipts"]:
            p = r["payload"]
            if p.get("body_sha256") and p.get("body_sha256") != ins["body_digest"]:
                findings.add("ATTESTATION_BINDING_MISMATCH", f"{r['path']}: receipt body_sha256 != canonical body digest of {ins['path']}")

    raw_rows = ledger_doc.get("rows")
    require(isinstance(raw_rows, list), "ledger_snapshot.json: rows missing")
    rows: list[dict[str, Any]] = []
    for row in raw_rows:
        require(isinstance(row, dict), "ledger_snapshot.json: row must be an object")
        require(isinstance(row.get("event_id"), str) and bool(row["event_id"]), "ledger_snapshot.json: row event_id missing")
        require(isinstance(row.get("kind"), str) and bool(row["kind"]), "ledger_snapshot.json: row kind missing")
        require(isinstance(row.get("ts"), int) and not isinstance(row.get("ts"), bool), "ledger_snapshot.json: row ts must be an integer")
        _row_pipe(row)
        rows.append(row)
    ledger_event_ids = [row["event_id"] for row in rows]
    if len(set(ledger_event_ids)) != len(ledger_event_ids):
        findings.add("DUPLICATE_LEDGER_IDENTIFIER", "an event_id appears more than once in the ledger snapshot")
    presented_rows = [x for x in rows if x.get("kind") != "session"]

    presented_meter_ids: set[str] = set()
    for r in api_receipts:
        eid = r["payload"].get("meter_event_id")
        if not isinstance(eid, str) or not eid:
            findings.add("LEDGER_RECEIPT_JOIN_MISMATCH", f"{r['path']}: receipt carries no meter_event_id")
            continue
        if eid in presented_meter_ids:
            findings.add(
                "DUPLICATE_METER_EVENT_IDENTIFIER",
                f"meter_event_id {eid} appears more than once across presented API receipts",
            )
        presented_meter_ids.add(eid)
        row = next((x for x in presented_rows if x.get("event_id") == eid), None)
        if row is None:
            findings.add("LEDGER_RECEIPT_JOIN_MISMATCH", f"{r['path']}: meter_event_id {eid} has no ledger row")
            continue
        if row.get("kind") != "api_call":
            findings.add("LEDGER_RECEIPT_JOIN_MISMATCH", f"{r['path']}: ledger row kind is not api_call")
        if row.get("path_sha256") != r["payload"].get("request_sha256"):
            findings.add("LEDGER_RECEIPT_JOIN_MISMATCH", f"{r['path']}: ledger path_sha256 != receipt request_sha256")
        if _row_pipe(row) != Decimal(str(r["payload"].get("pipe_usd"))):
            findings.add("LEDGER_RECEIPT_JOIN_MISMATCH", f"{r['path']}: ledger pipe_usd != receipt pipe_usd")

    counts = {"cache_hit": 0, "cache_miss": 0, "cache_bypass": 0}
    fetches = api_calls = 0
    pipe_total = Decimal("0")
    first_ts = last_ts = 0
    session_ids: set[str] = set()
    missing_session_id_rows: list[str] = []
    for row in presented_rows:
        pipe_total += _row_pipe(row)
        kind = row.get("kind")
        if kind == "cache_hit":
            counts["cache_hit"] += 1
        elif kind == "cache_miss":
            counts["cache_miss"] += 1
        elif kind == "cache_bypass":
            counts["cache_bypass"] += 1
        elif kind == "fetch":
            fetches += int(row.get("fetches") or 0)
        elif kind == "api_call":
            api_calls += 1
        ts = row["ts"]
        first_ts = ts if not first_ts else min(first_ts, ts)
        last_ts = max(last_ts, ts)
        sid = row.get("session_id")
        if isinstance(sid, str) and sid:
            session_ids.add(sid)
        else:
            missing_session_id_rows.append(row["event_id"])
    recount: dict[str, Any] = {
        "event_count": len(presented_rows),
        "pipe_usd": pipe_total,
        "cache_hits": counts["cache_hit"],
        "cache_misses": counts["cache_miss"],
        "cache_bypasses": counts["cache_bypass"],
        "fetches": fetches,
        "api_calls": api_calls,
        "first_ts": first_ts,
        "last_ts": last_ts,
    }
    for key, got in recount.items():
        claimed = session.get(key)
        if key == "pipe_usd":
            try:
                same = Decimal(str(claimed)) == got
            except InvalidOperation:
                same = False
        else:
            same = claimed == got
        if not same:
            findings.add("SESSION_SUM_MISMATCH", f"{key}: recomputed {got} != signed {claimed}")
    if missing_session_id_rows:
        findings.add(
            "SESSION_SHA_MISMATCH",
            f"presented ledger rows without a session_id: {missing_session_id_rows}",
        )
    if len(session_ids) != 1:
        findings.add("SESSION_SHA_MISMATCH", "presented ledger rows do not identify exactly one session_id")
    elif sha256_hex(next(iter(session_ids)).encode("utf-8")) != session.get("session_sha256"):
        findings.add("SESSION_SHA_MISMATCH", "sha256 of the ledger session id != session receipt session_sha256")
    ledger_rows_without_receipt = sum(
        1 for row in presented_rows if row.get("event_id") not in presented_meter_ids
    )

    meta = clock.get("slot_metadata")
    require(isinstance(meta, dict), "clock_proof.json: slot_metadata missing")
    leaves_hex = meta.get("leaves")
    require(isinstance(leaves_hex, list) and bool(leaves_hex), "clock_proof.json: slot_metadata.leaves missing")
    sealed: list[str] = []
    for h in leaves_hex:
        require(isinstance(h, str) and bool(HEX64_RE.match(h)), "clock_proof.json: a leaf is not 64 lowercase hex")
        sealed.append(h)
    root_bytes = rfc6962_root([bytes.fromhex(h) for h in sealed])
    root_hex = root_bytes.hex()
    external_hex = meta.get("external_leaves")
    require(isinstance(external_hex, list), "clock_proof.json: slot_metadata.external_leaves missing")
    commitment = clock.get("commitment")
    require(isinstance(commitment, dict), "clock_proof.json: commitment missing")
    if root_hex != meta.get("root_sha256"):
        findings.add("CLOCK_METADATA_MISMATCH", "recomputed root != slot_metadata.root_sha256 claim")
    if meta.get("leaf_count") != len(sealed):
        findings.add("CLOCK_METADATA_MISMATCH", "slot_metadata.leaf_count claim disagrees with the leaves list")
    if meta.get("external_leaf_count") != len(external_hex):
        findings.add("CLOCK_METADATA_MISMATCH", "slot_metadata.external_leaf_count claim disagrees with the external_leaves list")
    if clock.get("slot") != meta.get("slot"):
        findings.add("CLOCK_METADATA_MISMATCH", "top-level slot != slot_metadata.slot")
    if commitment.get("digest_sha256") != root_hex:
        findings.add("CLOCK_METADATA_MISMATCH", "commitment.digest_sha256 claim != recomputed root")
    if not all(isinstance(h, str) and bool(HEX64_RE.match(h)) for h in external_hex):
        findings.add("CLOCK_METADATA_MISMATCH", "slot_metadata.external_leaves contains an invalid leaf")
    if len(set(external_hex)) != len(external_hex):
        findings.add("CLOCK_METADATA_MISMATCH", "slot_metadata.external_leaves contains duplicate leaves")
    sealed_set = set(sealed)
    if not set(external_hex).issubset(sealed_set):
        findings.add("CLOCK_METADATA_MISMATCH", "slot_metadata.external_leaves contains a leaf outside the sealed slot")
    inclusions = clock.get("inclusions")
    require(isinstance(inclusions, list), "clock_proof.json: inclusions missing")
    by_index: dict[int, dict[str, Any]] = {}
    for inc in inclusions:
        require(isinstance(inc, dict), "clock_proof.json: inclusion must be an object")
        idx = inc.get("index")
        leaf_hex = inc.get("leaf_sha256")
        require(isinstance(idx, int) and not isinstance(idx, bool), "clock_proof.json: inclusion index must be an integer")
        require(0 <= idx < len(sealed), "clock_proof.json: inclusion index out of range")
        if idx in by_index:
            findings.add("INCLUSION_PROOF_INVALID", f"duplicate inclusion entry for index {idx}")
        by_index[idx] = inc
        if inc.get("leaf_count") != len(sealed):
            findings.add("CLOCK_METADATA_MISMATCH", f"inclusion at index {idx} leaf_count != sealed leaf count")
        leaf_type = inc.get("leaf_type")
        if leaf_type not in ("external", "receipt_signature"):
            findings.add("CLOCK_METADATA_MISMATCH", f"inclusion at index {idx} has an invalid leaf_type")
        if not isinstance(leaf_hex, str) or sealed[idx] != leaf_hex or not inclusion_folds(leaf_hex, inc.get("proof") or [], root_hex):
            findings.add("INCLUSION_PROOF_INVALID", f"inclusion at index {idx} does not fold to the recomputed root")
    missing_proofs = [i for i in range(len(sealed)) if i not in by_index]
    if missing_proofs:
        findings.add("INCLUSION_PROOF_INVALID", f"no inclusion proof presented for indices {missing_proofs}")
    typed_external = {
        sealed[idx]
        for idx, inc in by_index.items()
        if inc.get("leaf_type") == "external"
    }
    if set(external_hex) != typed_external:
        findings.add("CLOCK_METADATA_MISMATCH", "external_leaves inventory != the external leaves declared by inclusion types")
    ots_files = clock.get("ots_files") or []
    require(isinstance(ots_files, list), "clock_proof.json: ots_files must be a list")
    ots_checked = 0
    ots_ok = True
    if not ots_files:
        ots_ok = False
        if str(commitment.get("status") or "") not in ("", "sealed", "stamp_failed"):
            findings.add(
                "OTS_CONTAINER_MISMATCH",
                "clock_proof.json: commitment claims an external timestamp but lists no OTS container",
            )
    for ent in ots_files:
        require(isinstance(ent, dict), "clock_proof.json: ots_files entry must be an object")
        fname = ent.get("file")
        if not isinstance(fname, str) or not fname or "/" in fname or "\\" in fname or ".." in fname or ":" in fname:
            raise EvidenceError("PATH_TRAVERSAL", f"clock_proof.json: unsafe ots file name {fname!r}")
        p = _safe_rel_path(root, fname)
        if not p.is_file():
            ots_ok = False
            findings.add("OTS_CONTAINER_MISMATCH", f"{fname} is listed but missing")
            continue
        data = p.read_bytes()
        ots_checked += 1
        metadata_matches = ent.get("bytes") == len(data) and ent.get("ots_sha256") == sha256_hex(data)
        container_matches = data.startswith(OTS_MAGIC + b"\x01\x08" + root_bytes)
        if not (metadata_matches and container_matches):
            ots_ok = False
            findings.add(
                "OTS_CONTAINER_MISMATCH",
                f"{fname}: listed bytes/digest or container magic/version/detached root disagrees with recomputation",
            )
    anchored = bool(
        root_hex == meta.get("root_sha256") == commitment.get("digest_sha256")
        and ots_checked > 0
        and ots_ok
    )

    presented_leaf_sources: dict[str, list[str]] = {}
    for r in receipts:
        presented_leaf_sources.setdefault(r["leaf"], []).append(r["path"])
    for cc in control_checks:
        presented_leaf_sources.setdefault(cc["leaf"], []).append(cc["path"])
    sealed_set = set(sealed)
    for leaf, srcs in sorted(presented_leaf_sources.items()):
        if leaf not in sealed_set:
            findings.add("PRESENTED_LEAF_NOT_IN_SLOT", f"{srcs[0]}: leaf {leaf[:16]} is not in the sealed leaf list")
    explained = [h for h in sealed if h in presented_leaf_sources]
    unexplained = [h for h in sealed if h not in presented_leaf_sources]

    bank_rows = bank.get("rows")
    require(isinstance(bank_rows, list), "bank_statement.json: rows missing")
    seen_bank_ids: set[str] = set()
    bank_rows_ok: list[dict[str, Any]] = []
    for row in bank_rows:
        require(isinstance(row, dict), "bank_statement.json: row must be an object")
        for key in ("bank_row_id", "end_to_end_id", "payee_id", "currency"):
            require(isinstance(row.get(key), str) and bool(row.get(key)), f"bank_statement.json: row {key} missing")
        require(
            isinstance(row.get("settled_at_unix"), int) and not isinstance(row.get("settled_at_unix"), bool),
            f"bank_statement.json: row {row.get('bank_row_id')} settled_at_unix must be an integer",
        )
        parse_amount(row.get("amount"), f"bank_statement.json: row {row.get('bank_row_id')} amount")
        if row["bank_row_id"] in seen_bank_ids:
            findings.add("DUPLICATE_BANK_IDENTIFIER", f"bank_row_id {row['bank_row_id']} appears more than once")
            continue
        seen_bank_ids.add(row["bank_row_id"])
        bank_rows_ok.append(row)
    bank_e2es = [r["end_to_end_id"] for r in bank_rows_ok]
    if len(set(bank_e2es)) != len(bank_e2es):
        findings.add("DUPLICATE_END_TO_END_ID", "an end_to_end_id appears more than once across bank rows")
    bank_e2e_set = set(bank_e2es)
    bank_matched = 0
    bank_without = 0
    bank_unmatched_e2es: list[str] = []
    for row in bank_rows_ok:
        cands = ins_by_e2e.get(row["end_to_end_id"]) or []
        good = [
            c for c in cands
            if row["amount"] == c["query"]["amount"]
            and row["payee_id"] == c["query"]["payee_id"]
            and row["currency"] == c["query"]["currency"]
        ]
        if cands and not good:
            findings.add(
                "BANK_ROW_JOIN_MISMATCH",
                f"{row['bank_row_id']}: amount, payee or currency disagrees with the presented instruction for {row['end_to_end_id']}",
            )
        if any(c["receipts"] for c in good):
            bank_matched += 1
        else:
            bank_without += 1
            bank_unmatched_e2es.append(row["end_to_end_id"])
        for c in cands:
            cc = c["control_check"]
            if cc is not None and cc["outbound_rail_dispatch"] is False:
                findings.add(
                    "BANK_ROW_FOR_NON_DISPATCHED_INSTRUCTION",
                    f"{row['bank_row_id']}: control check {cc['path']} records outbound_rail_dispatch=false",
                )

    denied_without_dispatch = 0
    denied_dispatched = 0
    dispatch_without_instruction = 0
    dispatch_without_receipt = 0
    allow_not_dispatched = 0
    for cc in control_checks:
        ins_list = [i for i in instructions if i["control_check"] is cc]
        has_instruction = bool(ins_list)
        has_receipt = any(bool(i["receipts"]) for i in ins_list)
        has_bank = cc["end_to_end_id"] in bank_e2e_set
        if cc["outbound_rail_dispatch"]:
            if cc["decision"] == "DENY":
                denied_dispatched += 1
            if not has_instruction:
                dispatch_without_instruction += 1
            elif not has_receipt:
                dispatch_without_receipt += 1
        else:
            if has_instruction:
                findings.add(
                    "CONTROL_INSTRUCTION_MISMATCH",
                    f"{cc['path']}: outbound_rail_dispatch is false but an instruction is presented for {cc['end_to_end_id']}",
                )
            if has_bank:
                findings.add(
                    "BANK_ROW_FOR_NON_DISPATCHED_INSTRUCTION",
                    f"{cc['path']}: a bank assertion exists for a control check that records no dispatch",
                )
            if cc["decision"] == "DENY" and not has_instruction and not has_bank:
                denied_without_dispatch += 1
            if cc["decision"] == "ALLOW":
                allow_not_dispatched += 1

    receipts_without_bank = sum(
        1 for ins in instructions if ins["receipts"] and ins["e2e"] not in bank_e2e_set
    )
    uncovered_ledger_ids = [
        r["event_id"] for r in presented_rows if r.get("event_id") not in presented_meter_ids
    ]

    if unexplained:
        fact("SEALED_LEAF_UNEXPLAINED", len(unexplained), unexplained)
    if uncovered_ledger_ids:
        fact("LEDGER_ROW_WITHOUT_PRESENTED_RECEIPT", len(uncovered_ledger_ids), uncovered_ledger_ids)
    if bank_unmatched_e2es:
        fact("BANK_ASSERTION_WITHOUT_PRESENTED_RECEIPT", len(bank_unmatched_e2es), bank_unmatched_e2es)
    if denied_without_dispatch:
        fact("CONTROL_DENY_WITHOUT_DISPATCH", denied_without_dispatch, "control refusals with no presented instruction, receipt or bank assertion")
    if denied_dispatched:
        fact("CONTROL_DENY_DISPATCHED", denied_dispatched, "control refusals whose outbound_rail_dispatch is true")
    if dispatch_without_instruction:
        fact("DISPATCH_CLAIM_WITHOUT_INSTRUCTION", dispatch_without_instruction, "outbound_rail_dispatch=true with no presented instruction")
    if dispatch_without_receipt:
        fact("DISPATCH_CLAIM_WITHOUT_PRESENTED_RECEIPT", dispatch_without_receipt, "outbound_rail_dispatch=true with no presented receipt")
    if allow_not_dispatched:
        fact("CONTROL_ALLOW_WITHOUT_DISPATCH", allow_not_dispatched, "ALLOW decisions with outbound_rail_dispatch=false")
    if receipts_without_bank:
        fact("PRESENTED_RECEIPT_WITHOUT_BANK_ASSERTION", receipts_without_bank, "presented receipts with no bank assertion for their end_to_end_id")
    if receipts_without_instruction:
        fact(
            "PRESENTED_RECEIPT_WITHOUT_INSTRUCTION",
            len(receipts_without_instruction),
            receipts_without_instruction,
        )
    if attestations_not_presented:
        fact("ATTESTATION_NOT_PRESENTED", attestations_not_presented, "receipts carrying attest_sha256 whose attestation is not presented")
    if attestations_without_receipt:
        fact("ATTESTATION_WITHOUT_RECEIPT", attestations_without_receipt, "presented attestations not bound into any presented receipt")
    if receipts_not_cosigned:
        fact("PRESENTED_RECEIPT_NOT_COSIGNED", receipts_not_cosigned, "presented api_call receipts with no caller attestation binding")

    facts = {
        "anchored_root_matches": anchored,
        "slot_leaf_count": len(sealed),
        "presented_explained_leaf_count": len(explained),
        "unexplained_sealed_leaf_count": len(unexplained),
        "session_signed_event_count": session.get("event_count"),
        "presented_api_receipt_count": len(api_receipts),
        "ledger_rows_without_presented_receipt": ledger_rows_without_receipt,
        "bank_row_count": len(bank_rows_ok),
        "bank_rows_matched_to_presented_receipt": bank_matched,
        "bank_rows_without_presented_receipt": bank_without,
        "denied_without_dispatch_count": denied_without_dispatch,
    }
    doc = _base_doc("stage2_supplier_payments", facts, NOT_ESTABLISHED_STAGE2)
    doc["mandate_summary"] = {
        "currency": mandate.get("currency"),
        "per_payment_cap": mandate.get("per_payment_cap"),
        "approved_payees": list(mandate.get("approved_payees") or []),
        "approver_label": (mandate.get("approver") or {}).get("label"),
        "authority_basis": (mandate.get("approver") or {}).get("authority_basis"),
    }
    doc["payment_records"] = _payment_records(mandate, control_checks, instructions, bank_rows_ok)
    doc["evidence_findings"] = sorted(evidence, key=lambda x: x["code"])
    doc["artifacts"] = [
        {"path": e["path"], "kind": e["kind"], "sha256": sha256_hex(e["data"])} for e in entries
    ]
    doc["anchors"].update({
        "anchored_root_matches": anchored,
        "anchor_state": _anchor_state(commitment, ots_checked),
        "ots_container_checked": ots_checked,
        "slot": meta.get("slot") or clock.get("slot"),
        "recomputed_root_sha256": root_hex,
        "commitment_sha256": commitment_hex,
    })
    return doc


def _anchor_state(commitment: dict[str, Any], ots_checked: int) -> str:
    status = str(commitment.get("status") or "")
    if "bitcoin" in status and "pending" not in status:
        return "bitcoin_attestation_claimed_unverified_offline"
    if status == "calendar_pending_bitcoin":
        return "clock_container_pending_unverified" if ots_checked else "calendar_status_claimed_without_container"
    if status in ("stamp_failed", "sealed", ""):
        return "no_external_anchor_stamp"
    return f"unclassified_commitment_status:{status}"


def _stage2_failure(findings: Find, anchor_state: str) -> dict[str, Any]:
    doc = _base_doc("stage2_supplier_payments", _stage2_empty_facts(), NOT_ESTABLISHED_STAGE2)
    doc["mandate_summary"] = None
    doc["payment_records"] = []
    doc["anchors"]["anchor_state"] = anchor_state
    return _merge_mechanical(doc, findings)


def verify_stage2(root: Path) -> dict[str, Any]:
    findings = Find()
    try:
        doc = _verify_stage2_body(root, findings)
    except EvidenceError as exc:
        findings.add(exc.code, exc.detail)
        return _stage2_failure(findings, "not_evaluated")
    except Exception as exc:  # noqa: BLE001 - a verifier error is reported, never swallowed
        findings.add("VERIFIER_ERROR", f"{type(exc).__name__}: {exc}")
        return _stage2_failure(findings, "not_evaluated")
    return _merge_mechanical(doc, findings)


if __name__ == "__main__":
    sys.exit(main())














