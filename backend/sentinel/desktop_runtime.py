"""Run the local KingsGuard API and durable event worker for the desktop client."""

import argparse
import logging
import os
import signal
import sys
import threading
import time
from pathlib import Path

import uvicorn
from alembic import command
from alembic.config import Config
from sqlalchemy.orm import sessionmaker


def runtime_root():
    frozen_root = getattr(sys, "_MEIPASS", None)
    return Path(frozen_root) if frozen_root else Path(__file__).resolve().parents[1]


def initialize_database(root=None, database_url=None):
    root = Path(root or runtime_root()).resolve()
    config_path = root / "alembic.ini"
    if not config_path.is_file():
        raise RuntimeError("KingsGuard database migrations are missing")
    config = Config(str(config_path))
    config.set_main_option("script_location", str(root / "migrations"))
    if database_url:
        config.attributes["database_url"] = database_url
    command.upgrade(config, "head")

    from .db import SessionLocal, make_engine
    from .models import Control

    engine = make_engine(database_url) if database_url else None
    factory = sessionmaker(engine, expire_on_commit=False) if engine else SessionLocal
    with factory() as db:
        for name in ("write", "worker", "desktop_monitor"):
            if db.get(Control, name) is None:
                db.add(Control(id=name, value={}))
        db.commit()
    if engine:
        engine.dispose()


def run(port, *, stop_event=None, root=None):
    stop_event = stop_event or threading.Event()
    root = Path(root or runtime_root()).resolve()
    os.chdir(root)
    os.environ["SENTINEL_LOCAL_API_URL"] = f"http://127.0.0.1:{port}"
    initialize_database(root, os.environ.get("SENTINEL_DATABASE_URL"))

    from .api import app

    app.state.desktop_stop_event = stop_event
    server = uvicorn.Server(
        uvicorn.Config(
            app,
            host="127.0.0.1",
            port=port,
            log_level="warning",
            access_log=False,
            lifespan="on",
        )
    )
    api_thread = threading.Thread(target=server.run, name="kingsguard-api", daemon=True)
    api_thread.start()
    deadline = time.monotonic() + 30
    while not server.started and api_thread.is_alive() and time.monotonic() < deadline:
        if stop_event.wait(0.1):
            server.should_exit = True
            api_thread.join(timeout=10)
            return
    if not server.started:
        server.should_exit = True
        api_thread.join(timeout=10)
        raise RuntimeError("KingsGuard local API did not start")

    from .worker import run as run_worker

    worker_thread = threading.Thread(target=run_worker, args=(stop_event,), name="kingsguard-worker", daemon=True)
    worker_thread.start()
    logging.getLogger("sentinel.desktop").info("Local API and event worker are running on loopback port %s", port)
    try:
        while not stop_event.wait(0.25):
            if not api_thread.is_alive() or not worker_thread.is_alive():
                raise RuntimeError("KingsGuard local runtime stopped unexpectedly")
    finally:
        stop_event.set()
        server.should_exit = True
        worker_thread.join(timeout=10)
        api_thread.join(timeout=15)


def main(argv=None):
    parser = argparse.ArgumentParser(description="KingsGuard local desktop runtime")
    parser.add_argument("--port", type=int, required=True, choices=range(1024, 65536))
    args = parser.parse_args(argv)
    stop_event = threading.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: stop_event.set())
    run(args.port, stop_event=stop_event)


if __name__ == "__main__":
    main()
