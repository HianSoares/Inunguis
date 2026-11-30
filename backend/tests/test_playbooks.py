"""Unit tests for declarative PlaybookEngine, dry-run mode, simulation, and RBAC."""

import uuid
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any

from httpx import ASGITransport, AsyncClient

from app.api.health import get_db_manager, get_redis_manager
from app.core.config import Settings
from app.main import create_app
from app.models.enums import AlertSeverity, SourceTool, UserRole
from app.models.playbook_run import PlaybookRun
from app.schemas.playbook import (
    PlaybookActionSpec,
    PlaybookCondition,
    PlaybookDefinition,
    PlaybookSimulationResponse,
)
from app.services.playbook_engine import (
    PlaybookEngine,
    evaluate_condition,
    evaluate_conditions,
    load_playbooks,
)


def _playbook_settings(**overrides: Any) -> Settings:
    defaults: dict[str, Any] = {
        "_env_file": None,
        "app_env": "test",
        "playbooks_enabled": True,
        "playbooks_dry_run": True,
        "playbooks_dir": "app/playbooks/definitions",
    }
    defaults.update(overrides)
    return Settings(**defaults)


def test_load_bundled_yaml_playbooks() -> None:
    playbooks = load_playbooks("app/playbooks/definitions")
    by_id = {pb.id: pb for pb in playbooks}

    assert "critical-auto-enrich-and-notify" in by_id
    assert "privileged-ad-escalate" in by_id
    assert "high-risk-qradar-containment" in by_id

    assert by_id["critical-auto-enrich-and-notify"].enabled is True
    assert by_id["privileged-ad-escalate"].enabled is True
    assert by_id["high-risk-qradar-containment"].enabled is False


def test_condition_evaluator_operators_and_enrichment_fields() -> None:
    alert = SimpleNamespace(
        id=uuid.uuid4(),
        source_tool="qradar",
        severity="critical",
        risk_score=91,
        category="Credential Access / Brute Force",
        title="Multiple failed privileged logins",
        enrichment_context={
            "ad_context": {
                "identities": [
                    {"query": "maria.silva", "is_privileged": True},
                ]
            },
            "threat_intel": {
                "iocs": [
                    {"entity_type": "ip", "value": "185.220.101.1", "verdict": "malicious"},
                ]
            },
        },
    )

    assert evaluate_condition("qradar", "eq", "qradar") is True
    assert evaluate_condition("qradar", "neq", "wazuh") is True
    assert evaluate_condition(91, "gte", 80) is True
    assert evaluate_condition(91, "lte", 95) is True
    assert evaluate_condition("critical", "in", ["high", "critical"]) is True
    assert evaluate_condition("Credential Access / Brute Force", "contains", "brute") is True

    # Empty conditions must safely return False
    assert evaluate_conditions(alert, []) is False

    conditions = [
        PlaybookCondition(field="source_tool", operator="eq", value="qradar"),
        PlaybookCondition(field="severity", operator="in", value=["critical", "high"]),
        PlaybookCondition(field="risk_score", operator="gte", value=80),
        PlaybookCondition(field="category", operator="contains", value="Brute"),
        PlaybookCondition(field="enrichment.is_privileged", operator="eq", value=True),
        PlaybookCondition(field="enrichment.malicious_ioc", operator="eq", value=True),
    ]
    assert evaluate_conditions(alert, conditions) is True

    # AND semantics: failing one rule fails all
    failing = [*conditions, PlaybookCondition(field="risk_score", operator="lte", value=50)]
    assert evaluate_conditions(alert, failing) is False


async def test_playbook_engine_dry_run_simulates_and_persists_run_and_audit() -> None:
    alert = SimpleNamespace(
        id=uuid.uuid4(),
        source_tool=SourceTool.QRADAR.value,
        external_alert_id="QR-OFF-101",
        severity=AlertSeverity.CRITICAL.value,
        risk_score=88,
        category="Execution",
        title="Critical alert",
        enrichment_context={},
    )

    added_objects: list[Any] = []
    audit_events: list[dict[str, Any]] = []

    class _DummySession:
        committed = False

        def add(self, obj: Any) -> None:
            added_objects.append(obj)

        async def flush(self) -> None:
            return None

        async def commit(self) -> None:
            self.committed = True

    class _DummyAudit:
        async def record_event(self, **kwargs: Any) -> None:
            audit_events.append(kwargs)

    pb = PlaybookDefinition(
        id="pb-dry-test",
        name="Dry-Run Safety Test",
        enabled=True,
        trigger="on_alert_created",
        conditions=[PlaybookCondition(field="risk_score", operator="gte", value=80)],
        actions=[
            PlaybookActionSpec(type="enrich_alert", params={}),
            PlaybookActionSpec(type="block_ip_qradar", params={}),
        ],
    )

    session = _DummySession()
    engine = PlaybookEngine(
        session,  # type: ignore[arg-type]
        _playbook_settings(playbooks_dry_run=True),
        playbooks=[pb],
    )
    engine._audit_service = _DummyAudit()  # type: ignore[assignment]

    async def forbidden_exec(*_args: Any, **_kwargs: Any) -> dict[str, Any]:
        raise AssertionError("Real actions must NOT execute when dry_run=True")

    engine._execute_action = forbidden_exec  # type: ignore[method-assign]

    runs = await engine.evaluate_alert(alert, executed_by="ingestion_worker", commit=True)

    assert len(runs) == 1
    assert isinstance(added_objects[0], PlaybookRun)
    run = runs[0]
    assert run.playbook_id == "pb-dry-test"
    assert run.dry_run is True
    assert run.matched is True
    assert run.status == "simulated"
    assert len(run.actions_summary) == 2
    assert all(item["status"] == "simulated" for item in run.actions_summary)
    assert session.committed is True

    assert len(audit_events) == 1
    assert audit_events[0]["action"] == "playbook.executed"
    assert audit_events[0]["details"]["dry_run"] is True


async def test_playbook_engine_retroactive_simulation() -> None:
    now = datetime.now(tz=UTC)
    match_alert = SimpleNamespace(
        id=uuid.uuid4(),
        external_alert_id="QR-OFF-9001",
        source_tool=SourceTool.QRADAR.value,
        title="High severity match",
        severity=AlertSeverity.CRITICAL.value,
        risk_score=92,
        category="Execution",
        enrichment_context={},
        event_timestamp=now,
    )
    non_match_alert = SimpleNamespace(
        id=uuid.uuid4(),
        external_alert_id="WZ-1002",
        source_tool=SourceTool.WAZUH.value,
        title="Low score non-match",
        severity=AlertSeverity.LOW.value,
        risk_score=25,
        category="Baseline",
        enrichment_context={},
        event_timestamp=now,
    )

    class _Scalars:
        def __init__(self, items: list[Any]) -> None:
            self._items = items

        def all(self) -> list[Any]:
            return self._items

    class _ExecResult:
        def __init__(self, items: list[Any]) -> None:
            self._items = items

        def scalars(self) -> _Scalars:
            return _Scalars(self._items)

    added_runs: list[PlaybookRun] = []

    class _DummySession:
        def add(self, obj: Any) -> None:
            added_runs.append(obj)

        async def flush(self) -> None:
            return None

        async def commit(self) -> None:
            return None

        async def execute(self, _stmt: Any) -> _ExecResult:
            return _ExecResult([match_alert, non_match_alert])

    class _DummyAudit:
        async def record_event(self, **_kwargs: Any) -> None:
            return None

    engine = PlaybookEngine(
        _DummySession(),  # type: ignore[arg-type]
        _playbook_settings(),
    )
    engine._audit_service = _DummyAudit()  # type: ignore[assignment]

    sim = await engine.simulate_playbook(
        "critical-auto-enrich-and-notify",
        days=7,
        executed_by="admin.soc",
    )

    assert sim.dry_run is True
    assert sim.scanned_alerts == 2
    assert sim.matched_count == 1
    assert sim.matched_alerts[0].alert_id == match_alert.id
    assert sim.planned_actions == ["enrich_alert", "notify_soc"]
    assert added_runs[0].status == "simulated"
    assert added_runs[0].dry_run is True


async def test_playbooks_simulate_endpoint_rbac_403_and_200() -> None:
    from app.api.v1 import playbooks as playbooks_api
    from app.core.rbac import AuthenticatedActor

    class _FakeDb:
        is_configured = True

        async def get_session(self) -> Any:
            yield object()

    class _FakeRedis:
        client = None

    async def fake_actor(
        request: Any,
        *_args: Any,
        **_kwargs: Any,
    ) -> AuthenticatedActor:
        role_val = request.headers.get("X-Test-Role", "soc_analyst_n1")
        return AuthenticatedActor(
            user_id=uuid.uuid4(),
            username=f"user.{role_val}",
            role=UserRole(role_val),
            is_explicit_identity=True,
        )

    async def fake_sim(
        self: PlaybookEngine,
        playbook_id: str,
        *,
        days: int = 7,
        **_kwargs: Any,
    ) -> PlaybookSimulationResponse:
        _ = self
        return PlaybookSimulationResponse(
            playbook_id=playbook_id,
            playbook_name="Test PB",
            days=days,
            scanned_alerts=10,
            matched_count=2,
            planned_actions=["enrich_alert"],
            matched_alerts=[],
        )

    app = create_app(settings=_playbook_settings())
    app.dependency_overrides[get_db_manager] = lambda: _FakeDb()
    app.dependency_overrides[get_redis_manager] = lambda: _FakeRedis()

    orig_actor = playbooks_api.resolve_actor_for_session
    orig_sim = PlaybookEngine.simulate_playbook
    playbooks_api.resolve_actor_for_session = fake_actor  # type: ignore[assignment]
    PlaybookEngine.simulate_playbook = fake_sim  # type: ignore[method-assign]
    try:
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            n1_resp = await client.post(
                "/api/v1/playbooks/critical-auto-enrich-and-notify/simulate?days=7",
                headers={"X-Test-Role": "soc_analyst_n1"},
            )
            admin_resp = await client.post(
                "/api/v1/playbooks/critical-auto-enrich-and-notify/simulate?days=7",
                headers={"X-Test-Role": "admin"},
            )
        assert n1_resp.status_code == 403
        assert admin_resp.status_code == 200
        assert admin_resp.json()["matched_count"] == 2
    finally:
        playbooks_api.resolve_actor_for_session = orig_actor  # type: ignore[assignment]
        PlaybookEngine.simulate_playbook = orig_sim  # type: ignore[method-assign]
