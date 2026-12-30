"""Application settings (12-factor style, loaded from environment)."""

from typing import Literal

from pydantic import SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    # --- AI runtime (existing host Ollama on the llm-server) ---
    ollama_url: str = "http://host.docker.internal:11434"
    ollama_model: str = "qwen3.5:9b"

    # --- External LLM (optional) ---
    # "ollama" keeps every event on our own machines. "openai" sends REDACTED
    # events (app/redaction.py) to an OpenAI-compatible provider.
    llm_provider: Literal["ollama", "openai"] = "ollama"
    llm_base_url: str = ""  # https only, e.g. https://api.example.com/v1
    llm_api_key: SecretStr = SecretStr("")
    llm_model: str = ""
    llm_daily_limit: int = 200  # calls per UTC day, all features together
    llm_operator_reserve: int = 40  # of those, kept for operator requests
    llm_tools_reserve: int = 30  # and kept for findings of our own scanners
    llm_min_interval_seconds: float = 5.0  # start calls at least this far apart (provider rate limits)
    chat_daily_limit: int = 100  # questions on the chat page per UTC day (two calls each)
    # Our own public ranges (comma-separated CIDR). Private ranges are always hidden.
    llm_redact_networks: str = ""

    # --- CrowdSec LAPI ---
    crowdsec_lapi_url: str = "http://crowdsec:8080"
    crowdsec_machine_id: str = "edge-ai"
    crowdsec_machine_password: str = ""
    # Read-only bouncer key for /v1/decisions:
    #   cscli bouncers add edge-ai-readonly -o raw
    crowdsec_bouncer_key: str = ""

    # --- Data plane ---
    redis_url: str = "redis://redis:6379/0"
    database_url: str = "postgresql://edgeguard:secret@gateway-postgres:5432/edgeguard"

    # --- Auto-ingestion (Phase 4) ---
    ingest_enabled: bool = True       # watcher: poll LAPI for new alerts
    analyze_enabled: bool = True      # worker: run Analysis Agent per new alert
    poll_interval_seconds: int = 30
    # Incident id prefix for LAPI alerts. LAPI ids restart at 1 on a fresh
    # CrowdSec, so a deployment restored from another instance's database must
    # use its own prefix or the UNIQUE alert_id dedupe drops its new alerts.
    crowdsec_alert_prefix: str = "c-"

    # --- Detection / Decision / Defense (Phases 5-7) ---
    detection_enabled: bool = True    # cluster incidents into campaigns
    decide_enabled: bool = True       # run Policy Engine on analyzed incidents
    defense_auto_execute: bool = False  # FALSE = dry-run (human approval required)
                                        # TRUE = policy-approved L1 actions auto-execute

    # --- Attack Lab (Phase 8) — kill switch OFF by default ---
    attack_enabled: bool = False      # master kill switch for the Attack Simulator
    attack_target_allowlist: str = "juicelab.lab.local"  # comma-separated hosts
    attacker_url: str = "http://edge-attacker:8000"

    # --- Operation key gate (Phase 10c) ---
    # State-changing endpoints (attacks/run, decisions approve/reject,
    # events ingest, incidents requeue) require the X-Operation-Key header
    # matching this value. Empty = gate OFF (dev/tests only!) — production
    # .env MUST set it (see edge-ai/.env.example).
    operation_key: str = ""

    # --- Learning loop (Phase 9) ---
    learning_enabled: bool = True     # embed incidents into pgvector
    embedding_model: str = "nomic-embed-text:latest"  # 768 dims, 0.3GB
    embedding_dim: int = 768
    learning_batch: int = 10          # incidents embedded per loop tick
    similar_top_k: int = 3            # similar past incidents fed to Analysis

    # --- Safety switch (legacy stub, superseded by decisions workflow) ---
    defense_enabled: bool = False

    telemetry_enabled: bool = True
    sensor_directory: str = "/var/lib/edgeguard/sensors"
    wazuh_alerts_path: str = "/var/log/wazuh/alerts/alerts.json"

    request_history_enabled: bool = True
    request_log_path: str = "/var/log/traefik/access.log"
    request_max_rows: int = 100000
    request_retention_days: int = 7

    reports_enabled: bool = True  # a PDF per attack on the web gateway (app/reports.py)
    reports_daily_limit: int = 20  # per 24 hours, so a botnet cannot fill the disk

    # Project Comparison only requests fixed routes registered by an administrator.
    comparison_projects_json: str = "[]"
    comparison_autobot_url: str = ""

    intelligence_enabled: bool = True  # public catalog sync: KEV/DROP daily, ATT&CK weekly; NVD/EPSS on demand

    # --- Host isolation (Wazuh active response; see docs/containment.md) ---
    # Empty URL = not configured: isolate_host decisions fail closed. Use a
    # dedicated Wazuh API user that may only run active responses.
    wazuh_api_url: str = ""  # e.g. https://aiedge-wazuh-manager:55000
    wazuh_api_user: str = ""
    wazuh_api_password: str = ""
    wazuh_api_verify_tls: bool = False  # the manager's API cert is self-signed by default

    @property
    def external_llm(self) -> bool:
        return self.llm_provider == "openai"

    @property
    def active_model(self) -> str:
        return self.llm_model if self.external_llm else self.ollama_model


settings = Settings()
