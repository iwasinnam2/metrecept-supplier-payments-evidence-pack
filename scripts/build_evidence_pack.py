#!/usr/bin/env python3
"""Phase 2: mint one cohesive two-crossing session and freeze the evidence pack.

Run:  python scripts/build_evidence_pack.py        (from repo root, venv active)

Everything runs in-process against the FastAPI app on a fresh MemoryStore
(httpx ASGITransport; no Docker, no port, no Redis). The downstream business
API is a synthetic public host (https://example.com) served by an in-process
httpx.MockTransport, with gate_url/resolve_public_ip monkeypatched *inside
this script only* for that one host. No file under src/at_utility/ is touched
and the real api_passthrough receipt minting runs unmodified.

Outputs land in dist/metrecept_evidence_pack/ (see .pack_spec.md manifest).
The verifier and README are tracked sources under scripts/; this script
copies them into the pack byte for byte (copy_canonical_artifacts) and never
authors their text inline.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import os
import shutil
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from dotenv import load_dotenv  # noqa: E402

load_dotenv(ROOT / ".env")
# Deterministic local run: never let lifespan-style loops (unused here) or a
# stray region value change behaviour; the signer seed comes from .env.
os.environ["AT_REGION"] = "local"
os.environ["AT_CLOCK_AUTO_ANCHOR"] = "false"
os.environ["AT_CHECKER_ENABLED"] = "false"
if not (os.environ.get("AT_RECEIPT_ED25519_SEED_B64") or "").strip():
    raise SystemExit(
        "AT_RECEIPT_ED25519_SEED_B64 is not set (expected in .env); "
        "receipts would mint as None."
    )

import httpx  # noqa: E402

import at_utility.api_passthrough as api_passthrough  # noqa: E402
import at_utility.main as appmod  # noqa: E402
import at_utility.merkle_clock as merkle_clock  # noqa: E402
import at_utility.receipts as receipts  # noqa: E402
from at_utility.cache_trees import CacheTreeRegistry  # noqa: E402
from at_utility.checker import sweep as checker_sweep  # noqa: E402
from at_utility.checker.store import CheckerStore  # noqa: E402
from at_utility.compliance.url_gate import UrlGateResult  # noqa: E402
from at_utility.config import get_settings  # noqa: E402
from at_utility.ledger import CleanLedger  # noqa: E402
from at_utility.redis_store import MemoryStore  # noqa: E402
from at_utility.tenants import TenantRegistry  # noqa: E402

PACK = ROOT / "dist" / "metrecept_evidence_pack"
SESSION_ID = "evidence_pack_2026_001"
SERVICE_NAME = "settlement_api"
SERVICE_BASE_URL = "https://example.com"
SERVICE_PREFIX = "/v1/"
API_PATH = "/v1/disbursements"
API_QUERY: dict[str, Any] = {"beneficiary_ref": "vendor_0042"}
CHAT_MESSAGES: list[dict[str, Any]] = [
    {
        "role": "system",
        "content": "You are an operations agent preparing a vendor disbursement.",
    },
    {
        "role": "user",
        "content": "Summarise the settlement instruction for vendor_0042 "
        "and confirm the amount in USD.",
    },
]
# Exact downstream body bytes for the synthetic settlement API (ASCII only,
# so body_text.encode('utf-8') in the real minting path is byte-identical).
DOWNSTREAM_BODY: bytes = json.dumps(
    {
        "disbursement_id": "dsp_evidence_2026_001",
        "status": "settled",
        "amount_usd": 1250.50,
        "currency": "USD",
        "beneficiary_ref": "vendor_0042",
        "value_date": "2026-12-16",
    },
    sort_keys=True,
).encode("utf-8")
DOWNSTREAM_CALLS: list[dict[str, Any]] = []


def b64u_decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def decode_jws(jws: str) -> tuple[dict[str, Any], dict[str, Any]]:
    head, payload, _sig = jws.split(".")
    return json.loads(b64u_decode(head)), json.loads(b64u_decode(payload))


def write_bytes(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


def write_json(path: Path, obj: Any) -> None:
    write_bytes(path, (json.dumps(obj, indent=2, sort_keys=True) + "\n").encode("utf-8"))


def normalize_content(text: str) -> str:
    return text.replace("\r\n", "\n").replace("\r", "\n").strip()
def llm_canonical_preimage() -> dict[str, Any]:
    """Exact object hashed for the LLM crossing (cache.py request_digest)."""
    messages = []
    for msg in CHAT_MESSAGES:
        m = dict(msg)
        if isinstance(m.get("content"), str):
            m["content"] = normalize_content(m["content"])
        messages.append(m)
    return {
        "model": "mock",
        "messages": messages,
        "extras": {
            "fetch_web_context": False,
            "web_query": None,
            "web_urls": [],
            "web_purpose": None,
            "web_format": None,
            "temperature": None,
            "max_tokens": None,
            "cache_control": "no_store",
        },
    }


def api_canonical_preimage() -> dict[str, Any]:
    """Exact object hashed for the api_call crossing (main.py:4700)."""
    return {"service": SERVICE_NAME, "path": API_PATH, "query": API_QUERY}


def _receipt_header(resp: httpx.Response) -> str:
    jws = resp.headers.get("X-Metrecept-Receipt") or resp.headers.get("X-Ohm-Receipt") or ""
    if not jws:
        raise SystemExit(
            f"no receipt header on {resp.request.url} "
            f"(status {resp.status_code}): {resp.text[:500]}"
        )
    return jws.strip()


def _downstream_handler(request: httpx.Request) -> httpx.Response:
    DOWNSTREAM_CALLS.append(
        {
            "method": request.method,
            "url": str(request.url),
            "host_header": request.headers.get("host"),
            "authorization_present": bool(request.headers.get("Authorization")),
        }
    )
    return httpx.Response(
        200, content=DOWNSTREAM_BODY,
        headers={"content-type": "application/json"},
    )
async def amain() -> dict[str, Any]:
    settings = get_settings()
    store = MemoryStore()
    appmod.bind_runtime(appmod.state, store, settings, build_provider_shells=False)
    if not receipts.receipts_enabled():
        raise SystemExit("receipt key not loaded (check AT_RECEIPT_ED25519_SEED_B64)")
    api_key = sorted(settings.api_key_set)[0]
    tenant_rec = await appmod.state.tenants.resolve(api_key)
    if tenant_rec is None:
        raise SystemExit("bootstrap api key did not resolve to a tenant")
    auth_headers = {"Authorization": f"Bearer {api_key}", "X-Ohm-Session": SESSION_ID}

    real_gate_url = api_passthrough.gate_url
    real_resolve = api_passthrough.resolve_public_ip
    real_execute = appmod.execute_api_call
    mock_client = httpx.AsyncClient(
        transport=httpx.MockTransport(_downstream_handler), timeout=10.0
    )

    def gate_only_example(url: str) -> UrlGateResult:
        if str(url).startswith(SERVICE_BASE_URL):
            return UrlGateResult(True, "ok", "script-local synthetic public host")
        return real_gate_url(url)

    def resolve_only_example(host: str):
        if host == "example.com":
            return "93.184.215.14"
        return real_resolve(host)

    async def execute_with_mock(service, *, path, query=None, service_key="", **kw):
        return await real_execute(
            service, path=path, query=query, service_key=service_key,
            client=mock_client, **kw,
        )

    transport = httpx.ASGITransport(app=appmod.app)
    async with httpx.AsyncClient(
        transport=transport, base_url="http://testserver", timeout=30.0
    ) as client:
        api_passthrough.gate_url = gate_only_example
        api_passthrough.resolve_public_ip = resolve_only_example
        appmod.execute_api_call = execute_with_mock
        try:
            r1 = await client.post(
                "/v1/chat/completions",
                headers=auth_headers,
                json={"model": "mock", "cache_control": "no_store",
                      "messages": CHAT_MESSAGES},
            )
            if r1.status_code != 200:
                raise SystemExit(f"chat failed {r1.status_code}: {r1.text[:800]}")
            jws1, llm_response = _receipt_header(r1), r1.json()
            svc = await appmod.state.api_services.register(
                tenant_rec.tenant_id, name=SERVICE_NAME,
                base_url=SERVICE_BASE_URL, allowed_path_prefix=SERVICE_PREFIX,
                auth_header_name="Authorization", purpose="business_api_audit",
            )
            r2 = await client.post(
                "/v1/api_call",
                headers={**auth_headers,
                         "X-Ohm-Service-Key": "evidence-pack-synthetic-key"},
                json={"service": SERVICE_NAME, "path": API_PATH,
                      "query": API_QUERY, "purpose": "business_api_audit"},
            )
            if r2.status_code != 200:
                raise SystemExit(f"api_call failed {r2.status_code}: {r2.text[:800]}")
            jws2, api_text = _receipt_header(r2), r2.text
            # Snapshot session facts BEFORE minting the session receipt: the GET
            # itself appends a kind=session ledger row tagged with this session,
            # which must not inflate the two crossings in any report.
            pre_events = await appmod.state.ledger.list_events(
                org_id=tenant_rec.org_id or "", tenant_id=tenant_rec.tenant_id,
                session_id=SESSION_ID, limit=100,
            )
            r3 = await client.get(f"/v1/sessions/{SESSION_ID}", headers=auth_headers)
            if r3.status_code != 200:
                raise SystemExit(f"session failed {r3.status_code}: {r3.text[:800]}")
            session_body = r3.json()
            jws3 = (session_body.get("receipt") or "").strip()
            if not jws3:
                raise SystemExit(f"session receipt missing: {session_body}")
        finally:
            api_passthrough.gate_url = real_gate_url
            api_passthrough.resolve_public_ip = real_resolve
            appmod.execute_api_call = real_execute
        slot_id = merkle_clock.slot_id_at()
        stamped = await merkle_clock.stamp_slot(store, slot_id)
        if not stamped:
            raise SystemExit(f"stamp_slot returned None for slot {slot_id}")
        jwks = (await client.get(
            "/.well-known/http-message-signatures-directory"
        )).json()
        honesty = (await client.get("/v1/public/honesty")).json()
        slot_view = (await client.get(
            f"/v1/public/clock/slots/{slot_id}"
        )).json()
        inclusions: dict[str, Any] = {}
        for label, jws in (("01_llm_crossing", jws1),
                           ("02_api_passthrough", jws2),
                           ("03_session_receipt", jws3)):
            resp = await client.get(
                "/v1/public/clock/inclusion", params={"receipt": jws}
            )
            if resp.status_code != 200:
                raise SystemExit(
                    f"inclusion {label} failed {resp.status_code}: {resp.text[:500]}"
                )
            inclusions[label] = resp.json()
        summary = await checker_sweep.sweep(
            store, settings, CleanLedger(store, settings),
            tenants=TenantRegistry(store, settings), repo_root=ROOT,
            trees=CacheTreeRegistry(store),
        )
        checker_report = dict(summary)
        checker_report["open"] = [
            f.to_dict() for f in await CheckerStore(store).list_open()
        ]
    await mock_client.aclose()
    return {
        "settings": settings, "store": store, "tenant_id": tenant_rec.tenant_id,
        "svc": svc, "jws1": jws1, "jws2": jws2, "jws3": jws3,
        "llm_response": llm_response, "api_text": api_text,
        "session_body": session_body, "slot_id": slot_id,
        "stamped": stamped, "jwks": jwks, "honesty": honesty,
        "slot_view": slot_view, "inclusions": inclusions,
        "checker": checker_report, "pre_events": pre_events,
    }
SCRIPTS_DIR = ROOT / "scripts"
CANONICAL_VERIFIER = SCRIPTS_DIR / "verify_evidence_pack.py"
CANONICAL_README = SCRIPTS_DIR / "evidence_pack_README.md"
CANONICAL_REQUIREMENTS = b"cryptography\n"


def copy_canonical_artifacts(pack_dir: Path) -> None:
    """Copy the tracked verifier and README into a generated pack, byte for byte."""
    for src in (CANONICAL_VERIFIER, CANONICAL_README):
        if not src.is_file():
            raise SystemExit(f"canonical source missing: {src}")
    write_bytes(pack_dir / "verify_offline.py", CANONICAL_VERIFIER.read_bytes())
    write_bytes(pack_dir / "README.md", CANONICAL_README.read_bytes())
    write_bytes(pack_dir / "requirements.txt", CANONICAL_REQUIREMENTS)


def freeze(r: dict[str, Any]) -> dict[str, Any]:
    jws1, jws2, jws3 = r["jws1"], r["jws2"], r["jws3"]
    h1, p1 = decode_jws(jws1)
    h2, p2 = decode_jws(jws2)
    h3, p3 = decode_jws(jws3)
    if p1.get("kind") != "cache_bypass":
        raise SystemExit(f"expected cache_bypass, got {p1.get('kind')}: {p1}")
    if p2.get("kind") != "api_call":
        raise SystemExit(f"expected api_call, got {p2.get('kind')}: {p2}")
    if p3.get("kind") != "session" or int(p3.get("event_count") or 0) < 2:
        raise SystemExit(f"session payload unexpected: {p3}")

    llm_pre = llm_canonical_preimage()
    llm_bytes = json.dumps(
        llm_pre, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    api_pre = api_canonical_preimage()
    api_bytes = json.dumps(api_pre, sort_keys=True).encode("utf-8")
    llm_req_sha = hashlib.sha256(llm_bytes).hexdigest()
    api_req_sha = hashlib.sha256(api_bytes).hexdigest()
    llm_resp_bytes = json.dumps(
        r["llm_response"], sort_keys=True, separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    llm_resp_sha = hashlib.sha256(llm_resp_bytes).hexdigest()
    api_resp_bytes = r["api_text"].encode("utf-8")
    api_resp_sha = hashlib.sha256(api_resp_bytes).hexdigest()
    checks = {
        "llm_request_sha256": (llm_req_sha, p1.get("request_sha256")),
        "llm_response_sha256": (llm_resp_sha, p1.get("response_sha256")),
        "api_request_sha256": (api_req_sha, p2.get("request_sha256")),
        "api_response_sha256": (api_resp_sha, p2.get("response_sha256")),
    }
    for name, (got, want) in checks.items():
        if got != want:
            raise SystemExit(f"custody mismatch {name}: computed {got} != receipt {want}")
    if api_resp_bytes != DOWNSTREAM_BODY:
        raise SystemExit("api response text is not byte-identical to downstream body")

    if PACK.exists():
        shutil.rmtree(PACK)
    write_bytes(PACK / "receipts" / "01_llm_crossing.jws", jws1.encode("ascii"))
    write_bytes(PACK / "receipts" / "02_api_passthrough.jws", jws2.encode("ascii"))
    write_bytes(PACK / "receipts" / "03_session_receipt.jws", jws3.encode("ascii"))
    write_bytes(PACK / "local_payloads" / "01_llm_request_canonical.json", llm_bytes)
    write_bytes(PACK / "local_payloads" / "01_llm_response_canonical.json", llm_resp_bytes)
    write_bytes(PACK / "local_payloads" / "02_api_request_canonical.json", api_bytes)
    write_bytes(PACK / "local_payloads" / "02_api_response_raw.bin", api_resp_bytes)
    write_json(PACK / "local_payloads" / "digest_manifest.json", {
        "v": 1,
        "note": "Custody preimages only. None of these bytes are inside any JWS "
                "payload or Merkle leaf; digests are SHA-256 hex (lowercase).",
        "entries": [
            {"receipt": "receipts/01_llm_crossing.jws", "field": "request_sha256",
             "file": "01_llm_request_canonical.json",
             "encoding": "utf-8 JSON, sort_keys=True, separators=(',',':'), "
                         "ensure_ascii=False (cache.py request_digest)",
             "sha256": llm_req_sha},
            {"receipt": "receipts/01_llm_crossing.jws", "field": "response_sha256",
             "file": "01_llm_response_canonical.json",
             "encoding": "utf-8 JSON, sort_keys=True, separators=(',',':'), "
                         "ensure_ascii=False (receipts.response_digest)",
             "sha256": llm_resp_sha},
            {"receipt": "receipts/02_api_passthrough.jws", "field": "request_sha256",
             "file": "02_api_request_canonical.json",
             "encoding": "utf-8 JSON, sort_keys=True, default separators "
                         "(main.py api_call path_digest)",
             "sha256": api_req_sha},
            {"receipt": "receipts/02_api_passthrough.jws", "field": "response_sha256",
             "file": "02_api_response_raw.bin",
             "encoding": "raw decoded response body bytes, hashed verbatim "
                         "(receipts.response_digest_bytes)",
             "sha256": api_resp_sha},
        ],
        "session": {"id_local_custody_only": SESSION_ID,
                    "session_sha256_in_receipt": p3.get("session_sha256"),
                    "sha256": hashlib.sha256(SESSION_ID.encode("utf-8")).hexdigest()},
    })
    write_json(PACK / "local_payloads" / "ledger_snapshot.json", {
        "note": "Ledger rows for this session captured BEFORE the session "
                "receipt GET appended its own kind=session row.",
        "pre_session_events": [
            {"kind": e.kind, "event_id": e.event_id, "request_id": e.request_id,
             "ts": e.ts, "model": e.model, "pipe_usd": e.pipe_usd,
             "tokens": e.tokens, "api_service": e.api_service,
             "path_sha256": e.path_sha256, "request_digest": e.request_digest}
            for e in r["pre_events"]
        ],
        "receipt_meter_event_ids": {
            "01_llm_crossing": p1.get("meter_event_id"),
            "02_api_passthrough": p2.get("meter_event_id"),
        },
    })
    write_json(PACK / "jwks.json", r["jwks"])
    write_json(PACK / "honesty.json", r["honesty"])
    write_json(PACK / "checker_report.json", r["checker"])
    slot_view = r["slot_view"]
    commitment_full = slot_view.get("commitment_full") or {}
    atts = commitment_full.get("attestations") or []
    attestation_index = []
    for i, att in enumerate(atts):
        entry: dict[str, Any] = {
            "index": i,
            "calendar": att.get("calendar"),
            "http_status": att.get("http_status"),
            "error": att.get("error"),
            "ots_bytes": att.get("bytes"),
            "file": None,
        }
        if att.get("ots_b64"):
            raw = base64.b64decode(att["ots_b64"])
            fname = "clock_slot.ots" if i == 0 else f"clock_slot_{i}.ots"
            write_bytes(PACK / fname, raw)
            entry["file"] = fname
            entry["ots_sha256"] = hashlib.sha256(raw).hexdigest()
        attestation_index.append(entry)
    write_json(PACK / "clock_proof.json", {
        "v": 1,
        "slot": r["slot_id"],
        "slot_metadata": slot_view,
        "inclusions": r["inclusions"],
        "ots_attestations": attestation_index,
        "ots_status": commitment_full.get("status"),
        "note": "OTC .ots files are detached proofs for the slot root "
                "(file sha256 is NOT the root; the file digest inside is). "
                "Calendar-pending != Bitcoin-confirmed.",
    })

    # Negative control 1: 1-byte payload tamper, signature untouched.
    head_b64, payload_b64, sig_b64 = jws1.split(".")
    payload_obj = json.loads(b64u_decode(payload_b64))
    pipe = payload_obj.get("pipe_usd")
    if isinstance(pipe, (int, float)):
        payload_obj["pipe_usd"] = round(float(pipe) + 0.000001, 6)
    else:
        payload_obj["pipe_usd"] = 0.000001
    tampered_payload_b64 = b64u_encode(
        json.dumps(payload_obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
    )
    tampered = f"{head_b64}.{tampered_payload_b64}.{sig_b64}"
    write_bytes(PACK / "negative_controls" / "tampered_1byte.jws", tampered.encode("ascii"))

    # Negative control 2: claimed crossing set drops crossing #2.
    inc2 = r["inclusions"]["02_api_passthrough"]
    write_json(PACK / "negative_controls" / "omission_test.json", {
        "v": 1,
        "kind": "omission_fixture",
        "description": "Claimed set omits crossing 02_api_passthrough. Compare "
                       "against slot leaf_count/root and signed session "
                       "event_count: deterministic completeness failure.",
        "claimed_receipts": ["receipts/01_llm_crossing.jws",
                             "receipts/03_session_receipt.jws"],
        "omitted_receipt": "receipts/02_api_passthrough.jws",
        "omitted_leaf_sha256": inc2.get("leaf_sha256"),
        "slot": r["slot_id"],
        "slot_leaf_count": slot_view.get("leaf_count"),
        "slot_leaves": slot_view.get("leaves"),
        "slot_root_sha256": slot_view.get("root_sha256"),
        "session_event_count_signed": p3.get("event_count"),
        "session_api_calls_signed": p3.get("api_calls"),
        "inclusion_01": r["inclusions"]["01_llm_crossing"],
        "inclusion_03": r["inclusions"]["03_session_receipt"],
        "expected_failures": [
            "claimed crossing count (1) != signed session event_count",
            "omitted leaf present in slot leaves / leaf_count but unclaimed",
            "session api_calls (>=1) inconsistent with claimed set",
        ],
    })
    copy_canonical_artifacts(PACK)
    return {
        "headers": (h1, h2, h3), "payloads": (p1, p2, p3),
        "attestations": attestation_index, "tampered": tampered,
        "slot_view": slot_view,
    }


def print_report(info: dict[str, Any], r: dict[str, Any]) -> None:
    print("=== dist/metrecept_evidence_pack/ ===")
    for path in sorted(PACK.rglob("*")):
        if path.is_file():
            print(f"  {path.relative_to(PACK)}  ({path.stat().st_size} bytes)")
    for label, header, payload in zip(
        ("01_llm_crossing", "02_api_passthrough", "03_session_receipt"),
        info["headers"], info["payloads"],
    ):
        print(f"=== {label} header ===")
        print(json.dumps(header, indent=2, sort_keys=True))
        print(f"=== {label} payload ===")
        print(json.dumps(payload, indent=2, sort_keys=True))
    print("=== OTS stamping ===")
    for att in info["attestations"]:
        print(f"  calendar={att.get('calendar')} status={att.get('http_status')} "
              f"error={att.get('error')} file={att.get('file')} "
              f"bytes={att.get('ots_bytes')}")
    rep = r["checker"]
    print(f"=== Checker: findings_opened={rep.get('findings_opened')} "
          f"open_total={rep.get('open_total')} receipts={rep.get('receipts')} "
          f"crossings={rep.get('crossings')} ===")
    print(f"session={SESSION_ID} slot={r['slot_id']} "
          f"downstream_calls={json.dumps(DOWNSTREAM_CALLS)}")


def main() -> int:
    r = asyncio.run(amain())
    info = freeze(r)
    print_report(info, r)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

