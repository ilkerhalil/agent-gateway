"""Settings, read from POLICY_* environment variables. There is no switch that turns a check off."""

from pathlib import Path

from pydantic import SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="POLICY_")

    platform_url: str
    # OIDC token of this service (role `service`). Read on every call so it can be rotated.
    platform_token_file: Path
    docket_url: str
    docket_api_key: SecretStr
    grant_keys_dir: Path  # <kid>.pub Ed25519 keys of docket
    tools_dir: Path  # agent-catalog/tools
    host: str = "0.0.0.0"
    port: int = 8402
    guardrail_port: int = 9402
