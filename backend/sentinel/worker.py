import logging
import threading

from sqlalchemy import delete, select

from .config import settings
from .db import SessionLocal, lock
from .detection import process_event
from .models import Control, Event, RateBucket, Replay, SessionToken, now
from .response import expire_actions

log = logging.getLogger("sentinel.worker")


def process_batch(db, batch_size=None):
    event_ids = list(
        db.scalars(
            select(Event.id)
            .where(Event.processed.is_(False))
            .order_by(Event.seq)
            .limit(batch_size or settings().worker_batch)
        )
    )
    db.rollback()

    processed = 0
    for event_id in event_ids:
        try:
            # Keep the shared writer lock for one event only. A long detection
            # batch otherwise blocks sensor ingestion and health requests.
            lock(db)
            event = db.scalar(select(Event).where(Event.id == event_id))
            if event is None or event.processed:
                db.rollback()
                continue
            process_event(db, event)
            db.commit()
            processed += 1
        except Exception:
            db.rollback()
            raise

    try:
        lock(db)
        expire_actions(db)
        state = db.get(Control, "worker")
        state.value = {"last_heartbeat": now().isoformat(), "last_batch": processed, "status": "healthy"}
        for model in (Replay, RateBucket, SessionToken):
            db.execute(delete(model).where(model.expires_at < now()))
        db.commit()
    except Exception:
        db.rollback()
        raise
    return processed


def run(stop_event=None, *, idle_seconds=1, retry_seconds=3):
    logging.basicConfig(level=logging.INFO)
    stop_event = stop_event or threading.Event()
    redis = None
    if settings().redis_url:
        from redis import Redis

        redis = Redis.from_url(settings().redis_url, socket_timeout=2, socket_connect_timeout=2)
    while not stop_event.is_set():
        try:
            with SessionLocal() as db:
                count = process_batch(db)
            if redis:
                try:
                    redis.set("sentinel:worker:heartbeat", now().isoformat(), ex=30)
                except Exception:  # noqa: BLE001 - Redis heartbeat is ancillary; the durable database worker remains available.
                    log.warning("Redis unavailable; durable database processing continues")
            if not count:
                stop_event.wait(idle_seconds)
        except Exception:  # noqa: BLE001 - failed batches must roll back and retry rather than lose queued telemetry.
            log.error("Batch failed and rolled back; retrying in %s seconds", retry_seconds, exc_info=False)
            stop_event.wait(retry_seconds)


def main():
    run()


if __name__ == "__main__":
    main()
