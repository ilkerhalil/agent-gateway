"""Settings, read from POLICY_* environment variables. There is no switch that turns a check off."""

from pathlib import Path

from pydantic import Field, SecretStr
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
    # The OPA beside this service; it must not be reachable from anywhere else.
    opa_url: str = "http://127.0.0.1:8181"
    # True once agentgateway exchanges the run token for the person's (README.md). Until then a
    # write or egress with `acts_as: user` stays closed.
    token_exchange: bool = False
    # Per run and tool; a call over it is 429 with Retry-After.
    tool_calls_per_minute: int = Field(default=60, gt=0)
    # What the tool servers list, one URL each: agentgateway's port 8411 (schemas.py).
    tool_list_urls: list[str] = Field(min_length=1)
    schema_interval: float = Field(default=30, gt=0)  # seconds between two listings
    # A tool server that stops answering keeps its last listing for this long.
    schema_max_age: float = Field(default=120, gt=0)
    host: str = "0.0.0.0"
    port: int = 8402
    guardrail_port: int = 9402
