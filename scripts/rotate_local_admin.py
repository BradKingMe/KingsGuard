"""Rotate the local administrator secret without displaying it or resetting local data."""
import os
import secrets
from pathlib import Path

from dotenv import dotenv_values, set_key

root = Path(__file__).resolve().parents[1]
env_path = root / ".env"
if not env_path.is_file():
    raise SystemExit("No .env file found. Run scripts/setup.ps1 first.")
values = dotenv_values(env_path)
if values.get("SENTINEL_ENVIRONMENT", "development") != "development":
    raise SystemExit("This helper rotates development credentials only.")
if not values.get("SENTINEL_DATABASE_URL", "sqlite:///./sentinel.db").startswith("sqlite:"):
    raise SystemExit("This helper operates on the local SQLite database only.")

username = values.get("SENTINEL_ADMIN_USERNAME", "admin")
new_password = secrets.token_urlsafe(48)
set_key(str(env_path), "SENTINEL_ADMIN_PASSWORD", new_password, quote_mode="never")
for name, value in dotenv_values(env_path).items():
    if value is not None:
        os.environ[name] = value

os.chdir(root / "backend")
from sqlalchemy import select

from sentinel.db import SessionLocal
from sentinel.models import User
from sentinel.security import audit, passwords

with SessionLocal() as db:
    user = db.scalar(select(User).where(User.username == username))
    if not user or user.role != "admin":
        raise SystemExit("Local administrator was not found. Apply migrations and initialize the development database first.")
    user.password_hash = passwords.hash(new_password)
    audit(db, user.id, "auth.local_password_rotated", {"username": user.username})
    db.commit()

print("Local administrator password rotated. Read SENTINEL_ADMIN_PASSWORD from .env; the password was not displayed.")
