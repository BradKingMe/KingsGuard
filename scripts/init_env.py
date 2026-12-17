"""Create unique local secrets without printing them or overwriting existing configuration."""
from pathlib import Path
import secrets

root = Path(__file__).resolve().parents[1]
env = root / ".env"
if env.exists():
    print("Existing .env retained.")
else:
    template = (root / ".env.example").read_text(encoding="utf-8")
    for placeholder in ("GENERATE_AUDIT_KEY", "GENERATE_ENCRYPTION_KEY", "GENERATE_ADMIN_PASSWORD", "GENERATE_POSTGRES_PASSWORD"):
        template = template.replace(placeholder, secrets.token_urlsafe(36))
    env.write_text(template, encoding="utf-8")
    print("Created .env with unique local secrets. Read SENTINEL_ADMIN_PASSWORD there to sign in.")
