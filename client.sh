#!/usr/bin/env bash
#
# Point a supported local client at the single Luminate gateway.
#
set -euo pipefail
umask 077

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ENV_FILE="$REPO_DIR/.env"

CLAUDE_SETTINGS="${CLAUDE_SETTINGS:-$HOME/.claude/settings.json}"
CODEX_HOME="${CODEX_HOME:-$HOME/.codex}"
CODEX_CONFIG="$CODEX_HOME/config.toml"
CODEX_PROFILE_FILE="$CODEX_HOME/luminate.config.toml"

CODEX_BEGIN="# >>> luminate gateway (managed by client.sh) >>>"
CODEX_END="# <<< luminate gateway (managed by client.sh) <<<"

HOST=127.0.0.1
PORT=""
GATEWAY_URL=""
CLAUDE_URL=""
CODEX_URL=""
CODEX_MODEL=""
CLAUDE_PROVIDER=anthropic
CODEX_PROVIDER=openai
TOKEN=""
UNINSTALL=0
TARGETS=()

have() { command -v "$1" >/dev/null 2>&1; }

usage() {
  cat <<'EOF'
Point a local LLM client at the single Luminate gateway.

Usage:
  ./client.sh [options] claude|codex [...]
  ./client.sh --uninstall claude|codex [...]

The configured upstream must support the selected client's API protocol.

Options:
  --token TOKEN       Personal or shared token. Defaults to LUMINATE_AUTH_TOKEN, then .env.
  --url URL           Gateway root URL. Defaults to LUMINATE_PUBLIC_URL.
  --host HOST         Gateway host when --url is absent (default: 127.0.0.1).
  --port PORT         Gateway port when --url is absent (default: 7080).
  --claude-provider P Provider path for Claude (default: anthropic).
  --codex-provider P  Provider path for Codex (default: openai).
  --claude-url URL    Explicit Anthropic-compatible base URL.
  --codex-url URL     Explicit OpenAI-compatible base URL, including /v1.
  --codex-model NAME  Optional model pinned in the Codex profile.
  --settings PATH     Claude settings.json path.
  --uninstall         Remove Luminate settings for the selected clients.
  -h, --help          Show this help.
EOF
}

get_env_value() {
  local key="$1"
  [ -f "$ENV_FILE" ] || return 0
  awk -F= -v key="$key" '
    $1 == key {
      sub(/^[^=]*=/, "")
      sub(/\r$/, "")
      if (length($0) >= 2 && substr($0, 1, 1) == "\047" && substr($0, length($0), 1) == "\047") {
        print substr($0, 2, length($0) - 2)
      } else {
        print
      }
      exit
    }
  ' "$ENV_FILE"
}

backup_file() {
  [ -f "$1" ] || return 0
  local backup
  backup="$(mktemp "$1.bak.$(date +%Y%m%d-%H%M%S).XXXXXX")"
  cat "$1" > "$backup"
  echo "    backup: $backup"
}

validate_provider() {
  local name
  name="$(printf '%s' "$1" | tr 'ABCDEFGHIJKLMNOPQRSTUVWXYZ' 'abcdefghijklmnopqrstuvwxyz')"
  case "$name" in
    ""|all|healthz|*[!abcdefghijklmnopqrstuvwxyz0123456789_-]*)
      echo "error: provider names may contain only letters, digits, hyphen, and underscore, and cannot be all or healthz" >&2
      exit 1
      ;;
  esac
  printf '%s' "$name"
}

provider_url() {
  local provider
  provider="$(validate_provider "$1")"
  printf '%s/%s' "$GATEWAY_URL" "$provider"
}

resolve_connection() {
  [ -n "$TOKEN" ] || TOKEN="${LUMINATE_AUTH_TOKEN:-}"
  [ -n "$TOKEN" ] || TOKEN="$(get_env_value LUMINATE_AUTH_TOKEN)"
  case "${LUMINATE_REQUIRE_USER_TOKEN:-$(get_env_value LUMINATE_REQUIRE_USER_TOKEN)}" in
    true|True|TRUE|t|T|1)
      if [[ "$TOKEN" != lum_pat_* ]]; then
        echo "error: set LUMINATE_AUTH_TOKEN to a personal token from the dashboard under Tokens" >&2
        exit 1
      fi
      ;;
  esac
  if [ -z "$TOKEN" ]; then
    echo "error: set LUMINATE_AUTH_TOKEN or pass --token" >&2
    exit 1
  fi
  case "$TOKEN" in
    *$'\n'*|*$'\r'*)
      echo "error: gateway token cannot contain newlines" >&2
      exit 1
      ;;
  esac

  [ -n "$PORT" ] || PORT="${LUMINATE_PORT:-}"
  [ -n "$PORT" ] || PORT="$(get_env_value LUMINATE_PORT)"
  [ -n "$PORT" ] || PORT=7080

  [ -n "$GATEWAY_URL" ] || GATEWAY_URL="${LUMINATE_PUBLIC_URL:-}"
  [ -n "$GATEWAY_URL" ] || GATEWAY_URL="$(get_env_value LUMINATE_PUBLIC_URL)"
  [ -n "$GATEWAY_URL" ] || GATEWAY_URL="http://$HOST:$PORT"
  GATEWAY_URL="${GATEWAY_URL%/}"

  CLAUDE_PROVIDER="$(validate_provider "$CLAUDE_PROVIDER")"
  CODEX_PROVIDER="$(validate_provider "$CODEX_PROVIDER")"

  [ -n "$CLAUDE_URL" ] || CLAUDE_URL="$(provider_url "$CLAUDE_PROVIDER")"
  if [ -z "$CODEX_URL" ]; then
    CODEX_URL="$(provider_url "$CODEX_PROVIDER")"
    case "$CODEX_URL" in
      */v1) ;;
      *) CODEX_URL="$CODEX_URL/v1" ;;
    esac
  fi
}

configure_claude() {
  local python=""
  if have python3; then
    python=python3
  elif have python; then
    python=python
  else
    echo "error: Python is required to update Claude settings" >&2
    exit 1
  fi

  mkdir -p "$(dirname "$CLAUDE_SETTINGS")"
  backup_file "$CLAUDE_SETTINGS"
  SETTINGS_FILE="$CLAUDE_SETTINGS" \
  CLAUDE_BASE_URL="$CLAUDE_URL" \
  CLAUDE_HEADER="Proxy-Authorization: Bearer $TOKEN" \
  "$python" - <<'PY'
import json
import os

path = os.environ["SETTINGS_FILE"]
data = {}
if os.path.exists(path):
    with open(path, encoding="utf-8") as handle:
        text = handle.read().strip()
    if text:
        data = json.loads(text)
if not isinstance(data, dict):
    raise SystemExit("error: Claude settings must contain a JSON object")
env = data.get("env")
if not isinstance(env, dict):
    env = {}
env["ANTHROPIC_BASE_URL"] = os.environ["CLAUDE_BASE_URL"]
env["ANTHROPIC_CUSTOM_HEADERS"] = os.environ["CLAUDE_HEADER"]
data["env"] = env
with open(path, "w", encoding="utf-8") as handle:
    os.fchmod(handle.fileno(), 0o600)
    json.dump(data, handle, indent=2)
    handle.write("\n")
PY
  chmod 600 "$CLAUDE_SETTINGS"
  echo "Claude Code now uses $CLAUDE_URL"
}

uninstall_claude() {
  [ -f "$CLAUDE_SETTINGS" ] || {
    echo "Claude Code: no settings file to update"
    return
  }
  local python=""
  if have python3; then
    python=python3
  elif have python; then
    python=python
  else
    echo "error: Python is required to update Claude settings" >&2
    exit 1
  fi

  backup_file "$CLAUDE_SETTINGS"
  SETTINGS_FILE="$CLAUDE_SETTINGS" "$python" - <<'PY'
import json
import os

path = os.environ["SETTINGS_FILE"]
with open(path, encoding="utf-8") as handle:
    text = handle.read().strip()
data = json.loads(text) if text else {}
if not isinstance(data, dict):
    raise SystemExit("error: Claude settings must contain a JSON object")
env = data.get("env")
if isinstance(env, dict):
    env.pop("ANTHROPIC_BASE_URL", None)
    env.pop("ANTHROPIC_CUSTOM_HEADERS", None)
    if env:
        data["env"] = env
    else:
        data.pop("env", None)
with open(path, "w", encoding="utf-8") as handle:
    json.dump(data, handle, indent=2)
    handle.write("\n")
PY
  chmod 600 "$CLAUDE_SETTINGS"
  echo "Claude Code Luminate settings removed"
}

codex_strip_block() {
  [ -f "$CODEX_CONFIG" ] || return 0
  awk '
    /^# >>> luminate gateway \(managed by client\.sh\)/ { skip = 1; next }
    /^# <<< luminate gateway \(managed by client\.sh\)/ { skip = 0; next }
    !skip { print }
  ' "$CODEX_CONFIG"
}

configure_codex() {
  case "$CODEX_URL$TOKEN$CODEX_MODEL" in
    *$'\n'*|*$'\r'*|*'"'*|*'\'*)
      echo "error: Codex URL, token, and model cannot contain quotes, backslashes, or newlines" >&2
      exit 1
      ;;
  esac
  mkdir -p "$CODEX_HOME"
  backup_file "$CODEX_CONFIG"

  local tmp
  tmp="$(mktemp "$CODEX_HOME/config.toml.tmp.XXXXXX")"
  codex_strip_block > "$tmp"
  {
    printf '%s\n' "$CODEX_BEGIN"
    printf '[model_providers.luminate]\n'
    printf 'name = "Luminate"\n'
    printf 'base_url = "%s"\n' "$CODEX_URL"
    printf 'wire_api = "responses"\n'
    printf 'env_key = "OPENAI_API_KEY"\n'
    printf 'http_headers = { "Proxy-Authorization" = "Bearer %s" }\n' "$TOKEN"
    printf '%s\n' "$CODEX_END"
  } >> "$tmp"
  chmod 600 "$tmp"
  mv "$tmp" "$CODEX_CONFIG"

  {
    echo "# Managed by client.sh"
    echo 'model_provider = "luminate"'
    [ -n "$CODEX_MODEL" ] && printf 'model = "%s"\n' "$CODEX_MODEL"
  } > "$CODEX_PROFILE_FILE"
  chmod 600 "$CODEX_PROFILE_FILE"

  echo "Codex profile 'luminate' now uses $CODEX_URL"
  echo "Run: codex --profile luminate"
}

uninstall_codex() {
  if [ -f "$CODEX_CONFIG" ]; then
    backup_file "$CODEX_CONFIG"
    local tmp
    tmp="$(mktemp "$CODEX_HOME/config.toml.tmp.XXXXXX")"
    codex_strip_block > "$tmp"
    chmod 600 "$tmp"
    mv "$tmp" "$CODEX_CONFIG"
  fi
  if [ -f "$CODEX_PROFILE_FILE" ]; then
    rm "$CODEX_PROFILE_FILE"
  fi
  echo "Codex Luminate profile removed"
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --token) TOKEN="${2:?missing value}"; shift 2 ;;
    --url) GATEWAY_URL="${2:?missing value}"; shift 2 ;;
    --host) HOST="${2:?missing value}"; shift 2 ;;
    --port) PORT="${2:?missing value}"; shift 2 ;;
    --claude-provider) CLAUDE_PROVIDER="${2:?missing value}"; shift 2 ;;
    --codex-provider) CODEX_PROVIDER="${2:?missing value}"; shift 2 ;;
    --claude-url) CLAUDE_URL="${2:?missing value}"; shift 2 ;;
    --codex-url) CODEX_URL="${2:?missing value}"; shift 2 ;;
    --codex-model) CODEX_MODEL="${2:?missing value}"; shift 2 ;;
    --settings) CLAUDE_SETTINGS="${2:?missing value}"; shift 2 ;;
    --uninstall) UNINSTALL=1; shift ;;
    -h|--help) usage; exit 0 ;;
    claude|codex) TARGETS+=("$1"); shift ;;
    -*) echo "error: unknown option $1" >&2; usage; exit 1 ;;
    *) echo "error: unknown client $1" >&2; usage; exit 1 ;;
  esac
done

if [ "${#TARGETS[@]}" -eq 0 ]; then
  echo "error: select at least one client: claude or codex" >&2
  usage
  exit 1
fi

want() {
  local candidate="$1"
  local current
  for current in "${TARGETS[@]}"; do
    [ "$current" = "$candidate" ] && return 0
  done
  return 1
}

if [ "$UNINSTALL" -eq 1 ]; then
  want claude && uninstall_claude
  want codex && uninstall_codex
  exit 0
fi

resolve_connection
if want claude; then
  configure_claude
fi
if want codex; then
  configure_codex
fi
