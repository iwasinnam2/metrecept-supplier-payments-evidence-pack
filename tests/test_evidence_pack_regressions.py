"""Regression tests for the evidence-pack checker findings (GREEN-CI).

Covers: KNOWN_JWS_TYPES accepting both pre-cutover and current receipt
``typ`` values; the api_call receipt-to-ledger ID join; and the session
recount excluding the session receipt's own ledger row.
"""

from __future__ import annotations

import base64
import json

import pytest
from httpx import ASGITransport, AsyncClient

import at_utility.main as main_mod
from at_utility import receipts
from at_utility.api_passthrough import ApiCallResult
from at_utility.checker.values import check_sessions
from at_utility.config import get_settings
from at_utility.ledger import CleanLedger, LedgerEvent
from at_utility.main import app
from at_utility.redis_store import MemoryStore
from at_utility.tenants import TenantRegistry
from tests.app_state import wire_memory_app_state

HEADERS = {"Authorization": "Bearer sk-at-dev"}
RECEIPT_SEED = base64.urlsafe_b64encode(b"\x03" * 32).decode()
TENANT = "tenant_bootstrap_" + "sk-at-dev"[-8:]
SESSION = "evidence-pack-regression"


@pytest.fixture(autouse=True)
async def _mem_state(monkeypatch):
    monkeypatch.delenv(receipts.ENV_SEED, raising=False)
    store = await wire_memory_app_state()
    main_mod.state.settings.at_api_passthrough_enabled = True
    yield
    main_mod.state.settings.at_api_passthrough_enabled = False
    await store.close()


def test_known_jws_types_accepts_current_and_pre_cutover_typ():
    assert "metrecept-receipt+jws" in receipts.KNOWN_JWS_TYPES
    assert "ohm-receipt+jws" in receipts.KNOWN_JWS_TYPES


async def test_api_call_receipt_meter_event_id_joins_to_ledger_event_id(monkeypatch):
    monkeypatch.setenv(receipts.ENV_SEED, RECEIPT_SEED)

    async def _fake_execute(service, *, path, query=None, service_key="", **kwargs):
        return ApiCallResult(
            status_code=200,
            body_text=json.dumps({"ok": True}),
            byte_count=11,
            content_type="application/json",
            resolved_url=service.base_url + path,
        )

    monkeypatch.setattr(main_mod, "execute_api_call", _fake_execute)
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        reg = await client.post(
            "/v1/api_services",
            headers=HEADERS,
            json={
                "name": "vehicle_data",
                "base_url": "https://example.com",
                "allowed_path_prefix": "/v1",
                "auth_header_name": "X-Api-Key",
            },
        )
        assert reg.status_code == 200
        res = await client.post(
            "/v1/api_call",
            headers=HEADERS,
            json={"service": "vehicle_data", "path": "/v1/lookup", "query": {}},
        )
        assert res.status_code == 200
        jws = res.headers.get("x-ohm-receipt") or res.headers.get("x-metrecept-receipt")
        assert jws
        payload = receipts.verify_receipt(jws, receipts.receipt_public_jwk())
        eid = payload.get("meter_event_id")
        assert eid
        events = await main_mod.state.ledger.list_events(tenant_id=TENANT, limit=50)
        api_events = [e for e in events if e.kind == "api_call"]
        assert api_events[-1].event_id == eid


async def test_session_summary_and_checker_recount_exclude_session_row(monkeypatch):
    monkeypatch.setenv(receipts.ENV_SEED, RECEIPT_SEED)
    settings = get_settings()
    store = MemoryStore()
    ledger = CleanLedger(store, settings)
    ts = 1_700_000_000
    await ledger.append(
        tenant_id=TENANT, kind="cache_bypass", model="mock", pipe_usd=0.002,
        session_id=SESSION, event_id="evt-chat-1",
    )
    await ledger.append(
        tenant_id=TENANT, kind="api_call", pipe_usd=0.003,
        session_id=SESSION, event_id="evt-api-1",
    )
    # The GET /v1/sessions/{id} handler appends this row (kind=session,
    # pipe_usd = the session total) before minting; recounts must ignore it.
    await ledger.append(
        tenant_id=TENANT, kind="session", pipe_usd=0.005,
        session_id=SESSION, event_id="evt-session-1",
    )

    summary = await ledger.session_summary(tenant_id=TENANT, session_id=SESSION)
    assert summary["event_count"] == 2
    assert summary["pipe_usd"] == 0.005

    class _Sources:
        async def session_ids(self, tenant):
            return [SESSION]

    class _View:
        tenant_id = TENANT

    events = await ledger.list_events(tenant_id=TENANT, session_id=SESSION, limit=100)
    # LedgerEvent.ts is wall-clock at append; pin iat after every row so the
    # recount window (ev.ts <= iat) includes the session row it must exclude.
    events = [
        LedgerEvent(**{**e.__dict__, "ts": ts}) for e in events
    ]
    payload = {
        "kind": "session",
        "session_sha256": __import__("hashlib").sha256(SESSION.encode()).hexdigest(),
        "iat": ts + 10,
        "first_ts": ts,
        "last_ts": ts,
        "event_count": 2,
        "pipe_usd": 0.005,
        "cache_hits": 0,
        "cache_misses": 0,
        "cache_bypasses": 1,
        "fetches": 0,
        "api_calls": 1,
    }
    res = await check_sessions(_View(), [("dummy.jws", payload)], events, _Sources(), now=ts + 20)
    assert not res.findings, res.findings
