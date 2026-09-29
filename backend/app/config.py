from typing import Literal

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    # A bad value must not be printed in the startup error: these fields hold secrets.
    model_config = SettingsConfigDict(hide_input_in_errors=True)

    database_url: str
    cors_origins: list[str] = ["http://localhost:5173"]
    log_level: str = "INFO"

    # Sessions: HS256 JWT in an HttpOnly cookie (or Bearer header for API clients).
    jwt_secret: SecretStr = Field(min_length=32)
    session_minutes: int = 8 * 60

    # GitHub OAuth app. The callback goes through the frontend origin so the cookie lands there.
    github_client_id: str = ""
    github_client_secret: SecretStr = SecretStr("")
    github_oauth_redirect_url: str = "http://localhost:5173/api/auth/github/callback"
    frontend_url: str = "http://localhost:5173"

    # GitHub App (Checks API + webhooks). Empty = check runs are skipped / webhooks refused.
    github_app_id: str = ""
    github_app_private_key_path: str = ""
    github_webhook_secret: SecretStr = SecretStr("")
    github_api_url: str = "https://api.github.com"

    # Notifications. PR comments need the App's "Pull requests: write" permission.
    pr_comments: bool = True
    slack_notifications: bool = False  # flag; also needs SLACK_WEBHOOK_URL
    slack_webhook_url: SecretStr = SecretStr("")

    max_upload_bytes: int = 25 * 1024 * 1024
    retention_days: int = 365

    # CI authentication. GitHub OIDC is preferred: uploads must come from the repository's CommitShield workflow
    # on its default branch. Per-repository CI tokens stay available for local tools; turn them off in production.
    oidc_audience: str = "commitshield"
    oidc_workflow_path: str = ".github/workflows/commitshield.yml"
    allow_ci_tokens: bool = True

    # Rate limits (requests per minute per client IP). Set TRUST_PROXY_HEADERS=true only behind a proxy
    # you control (e.g. the cloudflared tunnel), so the real client IP is used.
    rate_limit_enabled: bool = True
    rate_limit_store: Literal["database", "memory"] = "database"  # database = shared by all API workers
    rate_limit_per_minute: int = 600
    rate_limit_auth_per_minute: int = 20
    rate_limit_upload_per_minute: int = 120
    rate_limit_webhook_per_minute: int = 300
    trust_proxy_headers: bool = False

    @field_validator("jwt_secret")
    @classmethod
    def _not_the_example_secret(cls, value: SecretStr) -> SecretStr:
        # The .env.example placeholder is long enough to pass min_length; starting with it would let anyone
        # who has read the repo sign admin sessions.
        if "replace-me" in value.get_secret_value().lower():
            raise ValueError("JWT_SECRET is still the .env.example placeholder; generate one with "
                             "python -c \"import secrets; print(secrets.token_urlsafe(48))\"")
        return value


settings = Settings()
