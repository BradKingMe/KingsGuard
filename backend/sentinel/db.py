from sqlalchemy import create_engine, event, select
from sqlalchemy.orm import sessionmaker

from .config import settings
from .models import Control


def make_engine(url):
    engine = create_engine(
        url,
        pool_pre_ping=True,
        connect_args={"check_same_thread": False, "timeout": 30} if url.startswith("sqlite") else {},
    )
    if url.startswith("sqlite"):

        @event.listens_for(engine, "connect")
        def sqlite_setup(conn, _):
            conn.execute("PRAGMA foreign_keys=ON")
            conn.execute("PRAGMA journal_mode=WAL")

    return engine


engine = make_engine(settings().database_url)
SessionLocal = sessionmaker(engine, expire_on_commit=False)


def get_db():
    with SessionLocal() as db:
        yield db


def lock(db, name="write"):
    # One transaction lock order for API writes, audit and worker. PostgreSQL serializes all writers.
    # SQLite uses a write statement to acquire the same database-wide write lock.
    if db.bind.dialect.name == "sqlite":
        from sqlalchemy import update

        db.execute(update(Control).where(Control.id == name).values(id=name))
    return db.scalar(select(Control).where(Control.id == name).with_for_update())
