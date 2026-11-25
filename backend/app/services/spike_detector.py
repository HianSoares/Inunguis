"""Redis sliding-window baseline breach (Spike Detection) service."""

from dataclasses import dataclass
from datetime import UTC, datetime
from decimal import Decimal
from typing import Literal

import structlog
from redis.asyncio import Redis
from redis.exceptions import RedisError

logger = structlog.get_logger(__name__)

SPIKE_REDIS_KEY_PREFIX = "hub_soar:spike:fp:"


def compute_spike_threshold(
    *,
    baseline_count_per_hour: int,
    spike_multiplier: Decimal,
    spike_min_absolute: int,
) -> Decimal:
    """Calculate official spike threshold: max(baseline * multiplier, min_absolute)."""
    return max(Decimal(baseline_count_per_hour) * spike_multiplier, Decimal(spike_min_absolute))


@dataclass(frozen=True, slots=True)
class SpikeEvaluationResult:
    """Result of sliding-window spike detection for an alert fingerprint."""

    is_spike: bool
    observed_count: int
    threshold: Decimal
    window_minutes: int
    backend: Literal["redis", "memory", "disabled"]


class InMemorySlidingWindowStore:
    """In-memory ZSET-equivalent sliding window for deterministic unit testing."""

    def __init__(self) -> None:
        self._buckets: dict[str, dict[str, float]] = {}

    def record_and_count(
        self,
        key: str,
        *,
        member: str,
        score_ts: float,
        cutoff_ts: float,
    ) -> int:
        """Prune entries <= cutoff_ts, add member at score_ts, and return window cardinality."""
        bucket = self._buckets.setdefault(key, {})
        expired = [k for k, ts in bucket.items() if ts <= cutoff_ts]
        for k in expired:
            del bucket[k]
        bucket[member] = score_ts
        return len(bucket)


class SpikeDetectorService:
    """Detect volume anomalies per alert fingerprint over a sliding time window."""

    def __init__(
        self,
        *,
        redis_client: Redis | None = None,
        window_minutes: int = 60,
        fallback_store: InMemorySlidingWindowStore | None = None,
    ) -> None:
        if window_minutes < 1:
            raise ValueError("window_minutes must be >= 1.")
        self._redis = redis_client
        self._window_minutes = window_minutes
        self._fallback_store = fallback_store

    async def record_and_evaluate(
        self,
        *,
        fingerprint_hash: str,
        event_id: str,
        baseline_count_per_hour: int,
        spike_multiplier: Decimal,
        spike_min_absolute: int,
        event_time: datetime | None = None,
    ) -> SpikeEvaluationResult:
        """Record an event in the sliding window and evaluate spike threshold breach."""
        threshold = compute_spike_threshold(
            baseline_count_per_hour=baseline_count_per_hour,
            spike_multiplier=spike_multiplier,
            spike_min_absolute=spike_min_absolute,
        )
        now = (event_time or datetime.now(tz=UTC)).astimezone(UTC)
        now_ts = now.timestamp()
        window_seconds = self._window_minutes * 60
        cutoff_ts = now_ts - window_seconds
        key = f"{SPIKE_REDIS_KEY_PREFIX}{fingerprint_hash}"
        member = f"{event_id}:{now_ts:.6f}"

        if self._redis is not None:
            try:
                async with self._redis.pipeline(transaction=True) as pipe:
                    pipe.zremrangebyscore(key, "-inf", cutoff_ts)
                    pipe.zadd(key, {member: now_ts})
                    pipe.zcard(key)
                    pipe.expire(key, window_seconds + 60)
                    results = await pipe.execute()

                raw_count = results[2]
                observed_count = (
                    raw_count if isinstance(raw_count, int) else int(str(raw_count))
                )
                return SpikeEvaluationResult(
                    is_spike=Decimal(observed_count) > threshold,
                    observed_count=observed_count,
                    threshold=threshold,
                    window_minutes=self._window_minutes,
                    backend="redis",
                )
            except (RedisError, OSError) as exc:
                logger.warning(
                    "spike_detector_redis_failed",
                    error_type=type(exc).__name__,
                    fingerprint_hash=fingerprint_hash,
                )
                return SpikeEvaluationResult(
                    is_spike=False,
                    observed_count=0,
                    threshold=threshold,
                    window_minutes=self._window_minutes,
                    backend="disabled",
                )

        if self._fallback_store is not None:
            observed_count = self._fallback_store.record_and_count(
                key,
                member=member,
                score_ts=now_ts,
                cutoff_ts=cutoff_ts,
            )
            return SpikeEvaluationResult(
                is_spike=Decimal(observed_count) > threshold,
                observed_count=observed_count,
                threshold=threshold,
                window_minutes=self._window_minutes,
                backend="memory",
            )

        return SpikeEvaluationResult(
            is_spike=False,
            observed_count=0,
            threshold=threshold,
            window_minutes=self._window_minutes,
            backend="disabled",
        )
