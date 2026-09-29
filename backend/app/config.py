from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings


class Settings(BaseSettings):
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
    retention_days: int = 365  # scan history kept per repository unless the repository overrides it


settings = Settings()
