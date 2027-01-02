import asyncio
import time

import pytest

from core.evidence.models import Evidence
from core.intelligence.assets import AssetType
from core.orchestration.scope import AssessmentScope
from core.orchestration.unified import UnifiedAssessmentEngine
from database.repository import Repository
from modules.dns_intelligence.collector import DNSCollection


def _scope(target="example.com", authorized=True, ref="regression-test"):
    return AssessmentScope(
        target=target,
        authorized=authorized,
        owner_or_reference=ref,
    )


class FakeDNSCollector:
    def __init__(self, observations=None, errors=None, delay=0.0):
        self.observations = observations or []
        self.errors = errors or []
        self.delay = delay
        self.calls = 0

    async def collect(self, target):
        self.calls += 1
        if self.delay:
            await asyncio.sleep(self.delay)
        collection = DNSCollection(target=target)
        for obs in self.observations:
            collection.observations.append(obs)
        for err in self.errors:
            collection.errors.append(err)
        return collection


def _obs(target, cat="dns.record", id_="obs-1"):
    return Evidence(
        id=id_,
        category=cat,
        title="obs",
        description="desc",
        target=target,
        source="test",
        metadata={"v": 1},
    )


@pytest.mark.asyncio
async def test_timeout_individual_check(tmp_path, monkeypatch):
    async def slow_domain(target, authorized):
        await asyncio.sleep(10)
        return None

    async def fake_ct(target, authorized):
        return []

    monkeypatch.setattr("core.orchestration.unified.lookup_domain", slow_domain)
    monkeypatch.setattr("core.orchestration.unified.discover_from_ct", fake_ct)

    repo = Repository(tmp_path / "t.db")
    engine = UnifiedAssessmentEngine(
        repository=repo,
        dns_collector=FakeDNSCollector(observations=[_obs("example.com")]),
        runner=__import__("core.orchestration.runner", fromlist=["AssessmentRunner"]).AssessmentRunner(
            max_concurrency=1, timeout_seconds=0.1
        ),
    )
    result = await engine.run(_scope())
    assert result["status"] in ("partial", "failed")
    assert result["error_count"] >= 1
    assert any(e["collector"] == "domain_rdap" for e in result["errors"])
    persisted = repo.list_evidence(result["assessment_id"])
    assert len(persisted) == result["finding_count"]


@pytest.mark.asyncio
async def test_concurrency_limit_enforced(tmp_path, monkeypatch):
    runner_mod = __import__("core.orchestration.runner", fromlist=["AssessmentRunner"])
    import time
    start = time.monotonic()

    async def slow_domain(target, authorized):
        await asyncio.sleep(0.1)
        return None

    async def slow_ct(target, authorized):
        await asyncio.sleep(0.1)
        return []

    monkeypatch.setattr("core.orchestration.unified.lookup_domain", slow_domain)
    monkeypatch.setattr("core.orchestration.unified.discover_from_ct", slow_ct)

    class SlowDNS:
        async def collect(self, target):
            await asyncio.sleep(0.1)
            c = DNSCollection(target=target)
            c.observations.append(_obs(target))
            return c

    repo = Repository(tmp_path / "c.db")
    engine = UnifiedAssessmentEngine(
        repository=repo,
        dns_collector=SlowDNS(),
        runner=runner_mod.AssessmentRunner(max_concurrency=1, timeout_seconds=5),
    )
    await engine.run(_scope())
    elapsed = time.monotonic() - start
    assert elapsed >= 0.25


@pytest.mark.asyncio
async def test_cancellation_propagation(tmp_path, monkeypatch):
    async def hanging(target, authorized):
        await asyncio.sleep(100)
        return None

    async def fake_ct(target, authorized):
        return []

    monkeypatch.setattr("core.orchestration.unified.lookup_domain", hanging)
    monkeypatch.setattr("core.orchestration.unified.discover_from_ct", fake_ct)

    repo = Repository(tmp_path / "cancel.db")
    engine = UnifiedAssessmentEngine(
        repository=repo,
        dns_collector=FakeDNSCollector(observations=[_obs("example.com")], delay=0.0),
        runner=__import__("core.orchestration.runner", fromlist=["AssessmentRunner"]).AssessmentRunner(
            max_concurrency=1, timeout_seconds=5
        ),
    )

    task = asyncio.ensure_future(engine.run(_scope()))
    await asyncio.sleep(0.05)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    # assessment should be marked cancelled (or at least not running)
    rows = repo.connect().execute("SELECT status FROM assessments").fetchall()
    statuses = {r[0] for r in rows}
    assert "running" not in statuses


@pytest.mark.asyncio
async def test_partial_failure_status(tmp_path, monkeypatch):
    async def boom(target, authorized):
        raise RuntimeError("boom")

    async def fake_ct(target, authorized):
        return []

    monkeypatch.setattr("core.orchestration.unified.lookup_domain", boom)
    monkeypatch.setattr("core.orchestration.unified.discover_from_ct", fake_ct)

    repo = Repository(tmp_path / "p.db")
    engine = UnifiedAssessmentEngine(
        repository=repo,
        dns_collector=FakeDNSCollector(observations=[_obs("example.com")]),
    )
    result = await engine.run(_scope())
    assert result["status"] == "partial"
    assert result["finding_count"] > 0
    assert result["error_count"] >= 1
    row = repo.connect().execute(
        "SELECT status FROM assessments WHERE id=?", (result["assessment_id"],)
    ).fetchone()
    assert row[0] == "partial"


@pytest.mark.asyncio
async def test_total_failure_status(tmp_path, monkeypatch):
    async def boom_dns(target):
        raise RuntimeError("dns boom")

    class FailingDNS:
        async def collect(self, target):
            raise RuntimeError("dns boom")

    async def boom_domain(target, authorized):
        raise RuntimeError("domain boom")

    async def boom_ct(target, authorized):
        raise RuntimeError("ct boom")

    async def boom_probe(*args, **kwargs):
        raise RuntimeError("probe boom")

    monkeypatch.setattr("core.orchestration.unified.lookup_domain", boom_domain)
    monkeypatch.setattr("core.orchestration.unified.discover_from_ct", boom_ct)
    monkeypatch.setattr("core.orchestration.unified.inspect_tls", boom_probe)
    monkeypatch.setattr("core.orchestration.unified.inspect_headers", boom_probe)

    repo = Repository(tmp_path / "tf.db")
    engine = UnifiedAssessmentEngine(
        repository=repo,
        dns_collector=FailingDNS(),
    )
    result = await engine.run(_scope())
    assert result["status"] == "failed"
    assert result["finding_count"] == 0
    row = repo.connect().execute(
        "SELECT status FROM assessments WHERE id=?", (result["assessment_id"],)
    ).fetchone()
    assert row[0] == "failed"


@pytest.mark.asyncio
async def test_repeat_assessments_persist(tmp_path, monkeypatch):
    async def fake_domain(target, authorized):
        return None

    async def fake_ct(target, authorized):
        return []

    monkeypatch.setattr("core.orchestration.unified.lookup_domain", fake_domain)
    monkeypatch.setattr("core.orchestration.unified.discover_from_ct", fake_ct)

    repo = Repository(tmp_path / "repeat.db")
    engine = UnifiedAssessmentEngine(
        repository=repo,
        dns_collector=FakeDNSCollector(observations=[_obs("example.com")]),
    )
    r1 = await engine.run(_scope())
    r2 = await engine.run(_scope())
    assert r1["assessment_id"] != r2["assessment_id"]
    e1 = repo.list_evidence(r1["assessment_id"])
    e2 = repo.list_evidence(r2["assessment_id"])
    assert len(e1) == r1["finding_count"]
    assert len(e2) == r2["finding_count"]
    assert len(e1) > 0 and len(e2) > 0


@pytest.mark.asyncio
async def test_persistence_failure_behavior(tmp_path, monkeypatch):
    async def fake_domain(target, authorized):
        return None

    async def fake_ct(target, authorized):
        return []

    monkeypatch.setattr("core.orchestration.unified.lookup_domain", fake_domain)
    monkeypatch.setattr("core.orchestration.unified.discover_from_ct", fake_ct)

    repo = Repository(tmp_path / "pf.db")
    engine = UnifiedAssessmentEngine(
        repository=repo,
        dns_collector=FakeDNSCollector(observations=[_obs("example.com")]),
    )

    # Make add_evidence raise to simulate persistence failure.
    orig = repo.add_evidence

    def failing(evidence, assessment_id=None):
        raise RuntimeError("db write failed")

    monkeypatch.setattr(repo, "add_evidence", failing)

    with pytest.raises(RuntimeError):
        await engine.run(_scope())

    # assessment should not remain running
    rows = repo.connect().execute("SELECT status FROM assessments").fetchall()
    statuses = {r[0] for r in rows}
    assert "running" not in statuses


@pytest.mark.asyncio
async def test_completion_timestamps_and_summaries(tmp_path, monkeypatch):
    async def fake_domain(target, authorized):
        return None

    async def fake_ct(target, authorized):
        return []

    monkeypatch.setattr("core.orchestration.unified.lookup_domain", fake_domain)
    monkeypatch.setattr("core.orchestration.unified.discover_from_ct", fake_ct)

    repo = Repository(tmp_path / "ts.db")
    engine = UnifiedAssessmentEngine(
        repository=repo,
        dns_collector=FakeDNSCollector(observations=[_obs("example.com")]),
    )
    result = await engine.run(_scope())
    assert "completed_at" in result
    assert result["completed_at"]
    assert "domain_profile" in result
    assert result["domain_profile"] is not None
    assert "asset_count" in result and result["asset_count"] >= 1
    row = repo.connect().execute(
        "SELECT status FROM assessments WHERE id=?", (result["assessment_id"],)
    ).fetchone()
    assert row[0] in ("completed", "partial", "failed")


@pytest.mark.asyncio
async def test_authorization_rejection_before_execution(tmp_path, monkeypatch):
    async def fake_domain(target, authorized):
        return None

    async def fake_ct(target, authorized):
        return []

    monkeypatch.setattr("core.orchestration.unified.lookup_domain", fake_domain)
    monkeypatch.setattr("core.orchestration.unified.discover_from_ct", fake_ct)

    repo = Repository(tmp_path / "auth.db")
    engine = UnifiedAssessmentEngine(
        repository=repo,
        dns_collector=FakeDNSCollector(observations=[_obs("example.com")]),
    )
    scope = _scope(authorized=False)
    with pytest.raises(PermissionError):
        await engine.run(scope)
    # no assessment row created
    count = repo.connect().execute("SELECT COUNT(*) FROM assessments").fetchone()[0]
    assert count == 0


@pytest.mark.asyncio
async def test_ip_assessment_path(tmp_path, monkeypatch):
    async def fake_ip(target, authorized):
        from modules.ip_intelligence.rdap import IPRegistration

        return IPRegistration(
            address="8.8.8.8",
            network_start="1.0.0.0",
            network_end="1.255.255.255",
            name="Google",
            country="US",
            handle="NET-8-8-8-0-1",
            source="rdap.org",
        )

    monkeypatch.setattr("core.orchestration.unified.lookup_ip", fake_ip)

    repo = Repository(tmp_path / "ip.db")
    engine = UnifiedAssessmentEngine(repository=repo)
    result = await engine.run(AssessmentScope(
        target="8.8.8.8",
        authorized=True,
        owner_or_reference="ip-test",
    ))
    assert result["status"] == "completed"
    assert result["finding_count"] >= 1
    assert any(f["category"] == "ip.registration" for f in result["findings"])
