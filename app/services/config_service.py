"""Re-export canonical provider configuration module from ``crag.provider_config``."""
from crag.provider_config import (
    CHAT_PROVIDERS,
    DEFAULTS,
    EMBEDDING_PROVIDERS,
    ENV,
    ENV_ALIASES,
    OPENAI_API_KEY_ENVS,
    ConfigService,
    get_openai_api_key,
)

__all__ = [
    "CHAT_PROVIDERS",
    "DEFAULTS",
    "EMBEDDING_PROVIDERS",
    "ENV",
    "ENV_ALIASES",
    "OPENAI_API_KEY_ENVS",
    "ConfigService",
    "get_openai_api_key",
]
