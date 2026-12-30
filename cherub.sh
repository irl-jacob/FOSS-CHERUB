#!/bin/sh
# One-command launcher for FOSS-CHERUB (Docker menu — no flags required).
set -e

IMAGE="foss-cherub:1.0.0"
TARGET="${1:-$PWD}"
if [ -d "$TARGET" ]; then
  TARGET="$(cd "$TARGET" && pwd)"
fi

if ! command -v docker >/dev/null 2>&1; then
  echo "Error: Docker is required. Install Docker Desktop / Engine and try again." >&2
  exit 1
fi

if ! docker image inspect "$IMAGE" >/dev/null 2>&1; then
  SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
  echo "Building $IMAGE (first run only)..."
  docker build -t "$IMAGE" "$SCRIPT_DIR"
fi

# Pass through optional AI keys without writing them to disk or baking into the image.
EXTRA_ENV=""
for VAR in GEMINI_API_KEY GOOGLE_API_KEY OPENAI_API_KEY ANTHROPIC_API_KEY \
           FOSS_CHERUB_NVD_API_KEY FOSS_CHERUB_CHAT_PROVIDER \
           FOSS_CHERUB_CHAT_MODEL FOSS_CHERUB_CHAT_BASE_URL \
           FOSS_CHERUB_ENABLE_EXTERNAL_PROVIDER; do
  eval "VAL=\${$VAR:-}"
  if [ -n "$VAL" ]; then
    EXTRA_ENV="$EXTRA_ENV -e $VAR"
  fi
done

# shellcheck disable=SC2086
exec docker run --rm -it \
  --add-host=host.docker.internal:host-gateway \
  -v "$TARGET:/workspace" \
  -v cherub-config:/home/cherub/.config/foss-cherub \
  -v cherub-data:/home/cherub/.local/share/foss-cherub \
  $EXTRA_ENV \
  "$IMAGE" menu
