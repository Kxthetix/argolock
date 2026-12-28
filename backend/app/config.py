from __future__ import annotations

from pathlib import Path
from typing import List, Optional
from pydantic_settings import BaseSettings, SettingsConfigDict


_BACKEND_DIR = Path(__file__).resolve().parent.parent
_NATIVE_CLASSIFIER_ARTIFACT = (
    _BACKEND_DIR
    / "native_intelligence"
    / "artifacts"
    / "argolock-cwe-classifier-cveorg-20261228.json"
)


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore", env_ignore_empty=True)

    # ── Application ───────────────────────────────────────────────────────────
    app_name: str = "ArgoLock"
    environment: str = "development"
    secret_key: str = "change-me-in-production"
    cors_origins: List[str] = ["*"]

    # ── MongoDB ───────────────────────────────────────────────────────────────
    mongodb_url: str = "mongodb://mongodb:27017"
    mongodb_db: str = "argolock"

    # ── Redis / Celery ────────────────────────────────────────────────────────
    redis_url: str = "redis://redis:6379/0"
    celery_broker_url: str = "redis://redis:6379/0"
    celery_result_backend: str = "redis://redis:6379/1"

    # ── Native Intelligence ───────────────────────────────────────────────────
    native_classifier_artifact_path: Optional[str] = str(_NATIVE_CLASSIFIER_ARTIFACT)
    native_classifier_artifact_sha256: Optional[str] = (
        "8041cfa15fcc7e13568e039ff1752a408ecd2f19bd208d6240eed703948ae3e8"
    )
    native_classifier_model_version: Optional[str] = "cveorg-cwe-20261228T082241Z"
    native_classifier_shadow_enabled: bool = True

    # ── Tool Execution ────────────────────────────────────────────────────────
    tool_execution_mode: str = "subprocess"  # docker | subprocess
    tool_timeout_seconds: int = 300
    nmap_docker_image: str = "instrumentisto/nmap:latest"
    nuclei_docker_image: str = "projectdiscovery/nuclei:latest"
    nikto_docker_image: str = "frapsoft/nikto:latest"
    sqlmap_docker_image: str = "paoloo/sqlmap:latest"
    subfinder_docker_image: str = "projectdiscovery/subfinder:latest"
    zap_base_url: str = "http://zap:8080"
    zap_api_key: str = "argolock-zap-key"

    # ── Reports ───────────────────────────────────────────────────────────────
    reports_dir: str = "/tmp/argolock_reports"

    # ── Safety ────────────────────────────────────────────────────────────────
    safe_mode: bool = True
    max_concurrent_scans: int = 3
    rate_limit_per_minute: int = 10

    # ── OAuth ─────────────────────────────────────────────────────────────────
    google_client_id: Optional[str] = None
    google_client_secret: Optional[str] = None
    github_client_id: Optional[str] = None
    github_client_secret: Optional[str] = None
    frontend_url: str = "http://localhost:5173"

    # ── OTP ───────────────────────────────────────────────────────────────────
    otp_expiry_minutes: int = 10
    smtp_host: Optional[str] = None
    smtp_port: int = 587
    smtp_user: Optional[str] = None
    smtp_password: Optional[str] = None


settings = Settings()
