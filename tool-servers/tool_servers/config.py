"""Settings, read from TOOLS_* environment variables. Credentials are read from files."""

from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="TOOLS_")

    key_file: Path  # the key agentgateway presents (backendAuth)
    jira_url: str  # Jira base URL, e.g. https://jira.example.internal
    jira_token_file: Path  # Data Center: personal access token; Cloud: API token
    jira_user: str | None = None  # Cloud only: the account email of the API token
    github_url: str  # REST base URL, e.g. https://github.example.internal/api/v3
    github_token_file: Path
    timeout_seconds: float = 10  # per upstream request
    host: str = "0.0.0.0"
    port: int = 8421
