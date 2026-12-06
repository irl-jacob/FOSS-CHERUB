# crag/config.py - CRAG configuration from environment variables
#
# All configuration is env-var driven. No hardcoded secrets.

import os
from typing import List


def _get_bool(name: str, default: bool = False) -> bool:
    val = os.getenv(name, str(default)).lower()
    return val in ("1", "true", "yes", "on")


def _get_int(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, str(default)))
    except ValueError:
        return default


def _get_float(name: str, default: float) -> float:
    try:
        return float(os.getenv(name, str(default)))
    except ValueError:
        return default


def _get_list(name: str, default: List[str]) -> List[str]:
    raw = os.getenv(name, "")
    if not raw:
        return list(default)
    return [item.strip() for item in raw.split(",") if item.strip()]


# ------------------------------------------------------------------
# Repository roots (authorized local roots for scan access)
# ------------------------------------------------------------------
AUTHORIZED_ROOTS: List[str] = _get_list(
    "FOSS_CHERUB_AUTHORIZED_ROOTS", [os.getcwd()]
)

# ------------------------------------------------------------------
# API / server
# ------------------------------------------------------------------
API_HOST: str = os.getenv("FOSS_CHERUB_API_HOST", "127.0.0.1")
API_PORT: int = _get_int("FOSS_CHERUB_API_PORT", 8082)
API_TOKEN: Optional[str] = os.getenv("FOSS_CHERUB_API_TOKEN")

# ------------------------------------------------------------------
# Model paths
# ------------------------------------------------------------------
MODEL_PATH: Optional[str] = os.getenv("FOSS_CHERUB_MODEL_PATH")

# ------------------------------------------------------------------
# Indexing
# ------------------------------------------------------------------
INDEX_BATCH_SIZE: int = _get_int("FOSS_CHERUB_INDEX_BATCH_SIZE", 100)
MAX_INDEX_FILE_SIZE: int = _get_int("FOSS_CHERUB_MAX_INDEX_FILE_SIZE", 1_000_000)

# ------------------------------------------------------------------
# Retrieval / fusion
# ------------------------------------------------------------------
LEXICAL_TOP_K: int = _get_int("FOSS_CHERUB_LEXICAL_TOP_K", 50)
SEMANTIC_TOP_K: int = _get_int("FOSS_CHERUB_SEMANTIC_TOP_K", 50)
STRUCTURAL_TOP_K: int = _get_int("FOSS_CHERUB_STRUCTURAL_TOP_K", 50)
HISTORICAL_TOP_K: int = _get_int("FOSS_CHERUB_HISTORICAL_TOP_K", 20)
RRF_K: int = _get_int("FOSS_CHERUB_RRF_K", 60)
FUSION_TOP_K: int = _get_int("FOSS_CHERUB_FUSION_TOP_K", 60)
FINAL_CONTEXT_CHUNKS: int = _get_int("FOSS_CHERUB_FINAL_CONTEXT_CHUNKS", 12)
TOKEN_BUDGET: int = _get_int("FOSS_CHERUB_TOKEN_BUDGET", 4096)

# ------------------------------------------------------------------
# Corrective controller bounds
# ------------------------------------------------------------------
MAX_CORRECTIVE_ROUNDS: int = _get_int("FOSS_CHERUB_MAX_CORRECTIVE_ROUNDS", 2)
MAX_RETRIEVAL_CALLS: int = _get_int("FOSS_CHERUB_MAX_RETRIEVAL_CALLS", 8)

# ------------------------------------------------------------------
# Security
# ------------------------------------------------------------------
ENABLE_EXTERNAL_PROVIDER: bool = _get_bool(
    "FOSS_CHERUB_ENABLE_EXTERNAL_PROVIDER", False
)
WEB_SEARCH_ENABLED: bool = _get_bool("FOSS_CHERUB_WEB_SEARCH_ENABLED", False)
SECRET_REDACTION_ENABLED: bool = _get_bool(
    "FOSS_CHERUB_SECRET_REDACTION_ENABLED", True
)

# ------------------------------------------------------------------
# Embedding model
# ------------------------------------------------------------------
EMBEDDING_MODEL_ID: Optional[str] = os.getenv("FOSS_CHERUB_EMBEDDING_MODEL_ID")
EMBEDDING_PROVIDER: str = os.getenv(
    "FOSS_CHERUB_EMBEDDING_PROVIDER", "sentence-transformers"
)
EMBEDDING_DIMENSIONS: int = _get_int("FOSS_CHERUB_EMBEDDING_DIMENSIONS", 384)

# ------------------------------------------------------------------
# Chat model
# ------------------------------------------------------------------
CHAT_PROVIDER: str = os.getenv("FOSS_CHERUB_CHAT_PROVIDER", "ollama")
CHAT_MODEL: Optional[str] = os.getenv("FOSS_CHERUB_CHAT_MODEL")
CHAT_BASE_URL: Optional[str] = os.getenv("FOSS_CHERUB_CHAT_BASE_URL")

# ------------------------------------------------------------------
# Logging / telemetry
# ------------------------------------------------------------------
LOG_LEVEL: str = os.getenv("FOSS_CHERUB_LOG_LEVEL", "INFO")
TELEMETRY_ENABLED: bool = _get_bool("FOSS_CHERUB_TELEMETRY_ENABLED", True)


# ------------------------------------------------------------------
# Placeholder type for optional imports
# ------------------------------------------------------------------
from typing import Optional  # noqa: E402

__all__ = [
    "AUTHORIZED_ROOTS",
    "API_HOST",
    "API_PORT",
    "API_TOKEN",
    "MODEL_PATH",
    "INDEX_BATCH_SIZE",
    "MAX_INDEX_FILE_SIZE",
    "LEXICAL_TOP_K",
    "SEMANTIC_TOP_K",
    "STRUCTURAL_TOP_K",
    "HISTORICAL_TOP_K",
    "RRF_K",
    "FUSION_TOP_K",
    "FINAL_CONTEXT_CHUNKS",
    "TOKEN_BUDGET",
    "MAX_CORRECTIVE_ROUNDS",
    "MAX_RETRIEVAL_CALLS",
    "ENABLE_EXTERNAL_PROVIDER",
    "WEB_SEARCH_ENABLED",
    "SECRET_REDACTION_ENABLED",
    "EMBEDDING_MODEL_ID",
    "EMBEDDING_PROVIDER",
    "EMBEDDING_DIMENSIONS",
    "CHAT_PROVIDER",
    "CHAT_MODEL",
    "CHAT_BASE_URL",
    "LOG_LEVEL",
    "TELEMETRY_ENABLED",
]
