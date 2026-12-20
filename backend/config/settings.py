"""Central configuration for PawTrack."""

import os
from dataclasses import dataclass
from pathlib import Path


DEFAULT_ALLOWED_ORIGINS = (
    "http://localhost:5173",
    "http://127.0.0.1:8765",
)


@dataclass(frozen=True)
class Settings:
    application_name: str = "PawTrack"
    version: str = "0.1.0"

    api_host: str = "127.0.0.1"
    api_port: int = 8765
    api_prefix: str = "/api/v1"

    allowed_hosts: tuple[str, ...] = ("127.0.0.1:8765",)
    allowed_origins: tuple[str, ...] = DEFAULT_ALLOWED_ORIGINS

    idle_threshold_seconds: int = 300
    retention_days: int = 90

    database_path: Path = Path("data/pawtrack.db")

    tracking_enabled_at_startup: bool = False


def load_settings() -> Settings:
    """Load and validate PawTrack configuration."""

    settings = Settings(
        api_host=os.getenv("PAWTRACK_API_HOST", "127.0.0.1"),
        api_port=int(os.getenv("PAWTRACK_API_PORT", "8765")),
        allowed_origins=tuple(
            origin.strip()
            for origin in os.getenv(
                "PAWTRACK_ALLOWED_ORIGINS",
                ",".join(DEFAULT_ALLOWED_ORIGINS),
            ).split(",")
            if origin.strip()
        ),
        idle_threshold_seconds=int(
            os.getenv("PAWTRACK_IDLE_THRESHOLD_SECONDS", "300")
        ),
        retention_days=int(
            os.getenv("PAWTRACK_RETENTION_DAYS", "90")
        ),
        database_path=Path(
            os.getenv("PAWTRACK_DATABASE_PATH", "data/pawtrack.db")
        ),
    )

    if settings.api_host != "127.0.0.1":
        raise ValueError("PawTrack API must bind to 127.0.0.1.")

    if settings.api_port != 8765:
        raise ValueError("PawTrack API port must remain fixed at 8765.")

    if not 1 <= settings.api_port <= 65535:
        raise ValueError("Invalid API port.")

    if settings.allowed_hosts != ("127.0.0.1:8765",):
        raise ValueError("PawTrack Host allowlist must remain strict.")

    if not settings.allowed_origins:
        raise ValueError("At least one allowed Origin is required.")

    if any(
        origin.rstrip("/") != origin
        or not origin.startswith(("http://", "https://"))
        for origin in settings.allowed_origins
    ):
        raise ValueError("Invalid allowed Origin configuration.")

    if settings.idle_threshold_seconds <= 0:
        raise ValueError("Idle threshold must be positive.")

    if settings.retention_days <= 0:
        raise ValueError("Retention period must be positive.")

    if not settings.api_prefix.startswith("/"):
        raise ValueError("API prefix must start with '/'.")

    return settings


settings = load_settings()
