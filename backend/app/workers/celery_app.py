"""Celery application and Beat schedule configuration (JSON-only)."""

from celery import Celery

from app.core.config import Settings, get_settings


def _resolve_celery_urls(settings: Settings) -> tuple[str, str]:
    broker = (
        settings.celery_broker_url.get_secret_value().strip()
        if settings.celery_broker_url is not None
        else ""
    )
    if not broker and settings.redis_url is not None:
        broker = settings.redis_url.get_secret_value().strip()
    if not broker:
        broker = "memory://"

    backend = (
        settings.celery_result_backend.get_secret_value().strip()
        if settings.celery_result_backend is not None
        else ""
    )
    if not backend and settings.redis_url is not None:
        backend = settings.redis_url.get_secret_value().strip()
    if not backend:
        backend = "cache+memory://"

    return broker, backend


def create_celery_app(settings: Settings | None = None) -> Celery:
    """Create configured Celery instance with JSON serialization and Beat polling."""
    cfg = settings or get_settings()
    broker_url, result_backend = _resolve_celery_urls(cfg)

    celery_instance = Celery(
        "hub_soar",
        broker=broker_url,
        backend=result_backend,
        include=["app.workers.tasks_ingestion", "app.workers.tasks_maintenance"],
    )
    celery_instance.conf.update(
        task_serializer="json",
        result_serializer="json",
        accept_content=["json"],
        timezone="UTC",
        enable_utc=True,
        task_acks_late=True,
        worker_prefetch_multiplier=1,
        broker_connection_retry_on_startup=True,
        beat_schedule={
            "poll-siem-connectors": {
                "task": "hub_soar.ingestion.poll_connectors",
                "schedule": float(cfg.ingestion_poll_interval_seconds),
            },
            "expire-learned-rules-ttl": {
                "task": "hub_soar.maintenance.expire_learned_rules",
                "schedule": float(cfg.ttl_expiration_interval_seconds),
            },
        },
    )
    return celery_instance


celery_app = create_celery_app()
app = celery_app
