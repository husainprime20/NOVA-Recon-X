import pytest

from modules.dns_intelligence.collector import DNSCollector


class FakeRecord:
    def __init__(self, value):
        self.value = value

    def to_text(self):
        return self.value


class FakeRRSet:
    name = "example.com."
    ttl = 300

    def __init__(self, values):
        self.records = [FakeRecord(value) for value in values]

    def __iter__(self):
        return iter(self.records)


class FakeAnswer:
    def __init__(self, values):
        self.rrset = FakeRRSet(values) if values else None


class FakeResolver:
    use_search_by_default = True

    async def resolve(self, name, record_type, **kwargs):
        assert kwargs["search"] is False

        if record_type == "A":
            return FakeAnswer(["192.0.2.10"])

        if record_type == "MX":
            return FakeAnswer(["10 mail.example.com."])

        return FakeAnswer([])


@pytest.mark.asyncio
async def test_dns_collector_records_observations():
    collector = DNSCollector(resolver=FakeResolver())
    result = await collector.collect("Example.COM.")

    assert result.target == "example.com"
    assert result.record_count == 2
    assert result.errors == []

    values = [
        item.metadata["value"]
        for item in result.observations
    ]
    assert "192.0.2.10" in values
    assert "10 mail.example.com." in values


@pytest.mark.asyncio
async def test_dns_collector_dmarc_query():
    class TrackingResolver(FakeResolver):
        def __init__(self):
            self.queries = []

        async def resolve(self, name, record_type, **kwargs):
            self.queries.append((name, record_type))
            return FakeAnswer([])

    resolver = TrackingResolver()
    collector = DNSCollector(resolver=resolver)

    await collector.collect("example.com")

    assert ("_dmarc.example.com", "TXT") in resolver.queries
    assert len(resolver.queries) == 9


def test_invalid_dns_limits_rejected():
    with pytest.raises(ValueError):
        DNSCollector(concurrency=0)

@pytest.mark.asyncio
async def test_dns_collector_timeout_is_enforced():
    import asyncio

    class SlowResolver:
        async def resolve(self, name, record_type, **kwargs):
            await asyncio.sleep(0.2)
            return FakeAnswer(["192.0.2.10"])

    collector = DNSCollector(
        timeout=0.02,
        lifetime=1.0,
        resolver=SlowResolver(),
    )

    result = await collector._query("example.com", "A")

    observations, error = result

    assert observations == []
    assert error is not None
    assert error.error_type == "Timeout"
