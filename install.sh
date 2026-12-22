#!/usr/bin/env bash
#
# Build and deploy the single-endpoint Luminate stack with Docker Compose.
#
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ENV_FILE="$REPO_DIR/.env"
COMPOSE_FILE="$REPO_DIR/docker-compose.yml"

SERVICES=(gateway dashboard)
SELECTED_SERVICES=()
CLEAN_FINDINGS=0
UNINSTALL=0

have() { command -v "$1" >/dev/null 2>&1; }

usage() {
  cat <<'EOF'
Deploy Luminate as one authenticated gateway plus its dashboard.

Usage:
  ./install.sh --route PROVIDER=URL [--route PROVIDER=URL ...] [options] [gateway|dashboard|all...]

Examples:
  ./install.sh --route openai=https://api.openai.com
  ./install.sh --route openai=https://api.openai.com --route anthropic=https://api.anthropic.com
  ./install.sh --route ollama=http://host.docker.internal:11434
  ./install.sh --bind-host 0.0.0.0 --public-host gateway.example.com --scheme https

Options:
  --route PROVIDER=URL     Provider route. Repeat for multiple providers.
  --default-provider NAME  Provider used for unprefixed paths like /v1/...
  --unauth-provider NAME   Allow this provider route without Proxy-Authorization.
  --no-auth-provider NAME  Alias for --unauth-provider.
  --port PORT              Host port for the gateway (default: 7080).
  --ui-port PORT           Host port for the dashboard (default: 9090).
  --bind-host HOST         Gateway host interface (default: 127.0.0.1).
                          Dashboard uses LUMINATE_UI_BIND_HOST in .env (default: 127.0.0.1).
  --public-host HOST       Hostname/IP printed in client URLs (default: 127.0.0.1).
  --scheme http|https      Public URL scheme; HTTPS also enables Secure dashboard cookies.
  --public-url URL         Exact public gateway URL.
  --dashboard-url URL      Browser-facing dashboard URL; HTTPS enables Secure cookies.
  --token TOKEN            Shared gateway token. Generated unless personal tokens are required.
  --ui-username USER       Dashboard username (default: admin).
  --ui-password PASSWORD   Dashboard password. Generated when absent.
  --mode observe|enforce   Enforce block rules (default) or observe.
  --redact none|hash|mask  Storage mode (default: mask).
  --redact-traffic MODE    none, rule, or all (default: none).
  --stream-mode MODE       tee or buffer (default: buffer).
  --rule-profile PROFILE   strict, balanced, dev, or prod (default: prod).
  --clean-findings         Clear findings and requests while preserving rules.
  --uninstall              Stop containers. The data volume and .env remain.
  -h, --help               Show this help.

Services:
  gateway                  The single public LLM traffic endpoint.
  dashboard                The authenticated administration UI.
  all                      Both services (default).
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

config_value() {
  local key="$1"
  local default="$2"
  local value="${!key-}"
  if [ -n "$value" ]; then
    printf '%s' "$value"
    return
  fi
  value="$(get_env_value "$key")"
  if [ -n "$value" ]; then
    printf '%s' "$value"
    return
  fi
  printf '%s' "$default"
}

gen_token() {
  if have openssl; then
    printf 'luminate-%s' "$(openssl rand -hex 32)"
  elif have python3; then
    python3 - <<'PY'
import secrets
print("luminate-" + secrets.token_hex(32), end="")
PY
  else
    local token
    token="$(LC_ALL=C tr -dc 'A-Za-z0-9' </dev/urandom | head -c 48 || true)"
    [ "${#token}" -eq 48 ] || {
      echo "error: could not generate a secure token; install openssl" >&2
      exit 1
    }
    printf 'luminate-%s' "$token"
  fi
}

with_timeout() {
  local seconds="$1"
  shift
  "$@" &
  local command_pid=$!
  (
    sleep "$seconds"
    kill -TERM "$command_pid" 2>/dev/null || true
    sleep 2
    kill -KILL "$command_pid" 2>/dev/null || true
  ) &
  local watcher_pid=$!
  local status=0
  wait "$command_pid" 2>/dev/null || status=$?
  kill -TERM "$watcher_pid" 2>/dev/null || true
  wait "$watcher_pid" 2>/dev/null || true
  return "$status"
}

require_docker() {
  have docker || {
    echo "error: Docker is not installed or is not on PATH" >&2
    exit 1
  }
  docker compose version >/dev/null 2>&1 || {
    echo "error: Docker Compose v2 is required (docker compose)" >&2
    exit 1
  }
  if ! with_timeout 20 docker version >/dev/null 2>&1; then
    echo "error: the Docker daemon is not responding" >&2
    echo "       Start Docker and verify that 'docker version' succeeds." >&2
    exit 1
  fi
}

validate_port() {
  local label="$1"
  local port="$2"
  case "$port" in
    *[!0-9]*|"")
      echo "error: $label must be an integer from 1 to 65535" >&2
      exit 1
      ;;
  esac
  if [ "$port" -lt 1 ] || [ "$port" -gt 65535 ]; then
    echo "error: $label must be an integer from 1 to 65535" >&2
    exit 1
  fi
}

validate_env_value() {
  local key="$1"
  local value="$2"
  case "$value" in
    *$'\n'*|*$'\r'*|*"'"*)
      echo "error: $key cannot contain newlines or single quotes" >&2
      exit 1
      ;;
  esac
}

append_env() {
  validate_env_value "$1" "$2"
  printf "%s='%s'\n" "$1" "$2"
}

is_service() {
  [ "$1" = "gateway" ] || [ "$1" = "dashboard" ]
}

add_service() {
  local candidate="$1"
  local current
  for current in ${SELECTED_SERVICES[@]+"${SELECTED_SERVICES[@]}"}; do
    [ "$current" = "$candidate" ] && return
  done
  SELECTED_SERVICES+=("$candidate")
}

select_all_services() {
  SELECTED_SERVICES=("${SERVICES[@]}")
}

service_selected() {
  local candidate="$1"
  local current
  for current in ${SELECTED_SERVICES[@]+"${SELECTED_SERVICES[@]}"}; do
    [ "$current" = "$candidate" ] && return 0
  done
  return 1
}

normalize_provider() {
  printf '%s' "$1" | tr 'ABCDEFGHIJKLMNOPQRSTUVWXYZ' 'abcdefghijklmnopqrstuvwxyz'
}

validate_provider() {
  local name
  name="$(normalize_provider "$1")"
  case "$name" in
    ""|all|healthz|*[!abcdefghijklmnopqrstuvwxyz0123456789_-]*)
      echo "error: provider names may contain only letters, digits, hyphen, and underscore, and cannot be all or healthz" >&2
      exit 1
      ;;
  esac
  if [ "${#name}" -gt 64 ]; then
    echo "error: provider name '$name' is too long" >&2
    exit 1
  fi
  printf '%s' "$name"
}

append_route() {
  local route="$1"
  if [ "${ROUTE_SET:-0}" -eq 0 ]; then
    ROUTES=""
  fi
  ROUTES="${ROUTES:+$ROUTES,}$route"
  ROUTE_SET=1
}

append_unauthenticated_provider() {
  local provider
  provider="$(validate_provider "$1")"
  if [ "${UNAUTHENTICATED_SET:-0}" -eq 0 ]; then
    UNAUTHENTICATED_PROVIDERS=""
  fi
  UNAUTHENTICATED_PROVIDERS="${UNAUTHENTICATED_PROVIDERS:+$UNAUTHENTICATED_PROVIDERS,}$provider"
  UNAUTHENTICATED_SET=1
}

validate_routes() {
  local raw="$1"
  local remaining="$raw"
  local part name upstream seen
  [ -n "$raw" ] || {
    echo "error: no provider routes configured" >&2
    echo "       Pass --route openai=https://api.openai.com." >&2
    exit 1
  }
  seen=" "
  while [ -n "$remaining" ]; do
    case "$remaining" in
      *,*) part="${remaining%%,*}"; remaining="${remaining#*,}" ;;
      *) part="$remaining"; remaining="" ;;
    esac
    case "$part" in
      *=*) ;;
      *) echo "error: route must be PROVIDER=URL" >&2; exit 1 ;;
    esac
    name="$(validate_provider "${part%%=*}")"
    upstream="${part#*=}"
    [ -n "$upstream" ] || {
      echo "error: route '$name' has an empty upstream URL" >&2
      exit 1
    }
    case "$seen" in
      *" $name "*) echo "error: duplicate provider route '$name'" >&2; exit 1 ;;
    esac
    seen="$seen$name "
  done
}

validate_unauthenticated_providers() {
  local raw="$1"
  local routes="$2"
  local remaining part name route_remaining route_part route_name found
  [ -n "$raw" ] || return 0
  remaining="$raw"
  while [ -n "$remaining" ]; do
    case "$remaining" in
      *,*) part="${remaining%%,*}"; remaining="${remaining#*,}" ;;
      *) part="$remaining"; remaining="" ;;
    esac
    name="$(validate_provider "$part")"
    found=0
    route_remaining="$routes"
    while [ -n "$route_remaining" ]; do
      case "$route_remaining" in
        *,*) route_part="${route_remaining%%,*}"; route_remaining="${route_remaining#*,}" ;;
        *) route_part="$route_remaining"; route_remaining="" ;;
      esac
      route_name="$(validate_provider "${route_part%%=*}")"
      if [ "$route_name" = "$name" ]; then
        found=1
        break
      fi
    done
    if [ "$found" -ne 1 ]; then
      echo "error: unauthenticated provider '$name' is not configured in --route" >&2
      exit 1
    fi
  done
}

validate_default_provider() {
  local name="$1"
  local routes="$2"
  local route_remaining route_part route_name
  [ -n "$name" ] || return 0
  name="$(validate_provider "$name")"
  route_remaining="$routes"
  while [ -n "$route_remaining" ]; do
    case "$route_remaining" in
      *,*) route_part="${route_remaining%%,*}"; route_remaining="${route_remaining#*,}" ;;
      *) route_part="$route_remaining"; route_remaining="" ;;
    esac
    route_name="$(validate_provider "${route_part%%=*}")"
    if [ "$route_name" = "$name" ]; then
      return 0
    fi
  done
  echo "error: default provider '$name' is not configured in --route" >&2
  exit 1
}

provider_list() {
  local remaining="$1"
  local part name out
  out=""
  while [ -n "$remaining" ]; do
    case "$remaining" in
      *,*) part="${remaining%%,*}"; remaining="${remaining#*,}" ;;
      *) part="$remaining"; remaining="" ;;
    esac
    name="$(validate_provider "${part%%=*}")"
    out="${out:+$out, }$name"
  done
  printf '%s' "$out"
}

build_ui_stores() {
  local remaining="$1"
  local part name out
  out=""
  while [ -n "$remaining" ]; do
    case "$remaining" in
      *,*) part="${remaining%%,*}"; remaining="${remaining#*,}" ;;
      *) part="$remaining"; remaining="" ;;
    esac
    name="$(validate_provider "${part%%=*}")"
    out="${out:+$out,}$name=/data/luminate/$name"
  done
  printf '%s' "$out"
}

BIND_HOST="$(config_value LUMINATE_BIND_HOST 127.0.0.1)"
UI_BIND_HOST="$(config_value LUMINATE_UI_BIND_HOST 127.0.0.1)"
PUBLIC_HOST="$(config_value LUMINATE_PUBLIC_HOST 127.0.0.1)"
PUBLIC_SCHEME="$(config_value LUMINATE_PUBLIC_SCHEME http)"
PORT="$(config_value LUMINATE_PORT 7080)"
UI_PORT="$(config_value LUMINATE_UI_PORT 9090)"
ROUTES="$(config_value LUMINATE_PROVIDER_ROUTES "")"
DEFAULT_PROVIDER="$(config_value LUMINATE_DEFAULT_PROVIDER "")"
UNAUTHENTICATED_PROVIDERS="$(config_value LUMINATE_UNAUTHENTICATED_PROVIDERS "")"
UI_STORES="$(config_value LUMINATE_UI_STORES "")"
PUBLIC_URL="$(config_value LUMINATE_PUBLIC_URL "")"
DASHBOARD_URL="$(config_value LUMINATE_DASHBOARD_PUBLIC_URL "")"
TOKEN="$(config_value LUMINATE_AUTH_TOKEN "")"
REQUIRE_USER_TOKEN="$(config_value LUMINATE_REQUIRE_USER_TOKEN false)"
UI_USERNAME="$(config_value LUMINATE_UI_USERNAME admin)"
UI_PASSWORD="$(config_value LUMINATE_UI_PASSWORD "")"
MODE="$(config_value LUMINATE_MODE enforce)"
REDACT="$(config_value LUMINATE_REDACT_STORAGE mask)"
REDACT_TRAFFIC="$(config_value LUMINATE_REDACT_TRAFFIC none)"
STREAM_MODE="$(config_value LUMINATE_STREAM_MODE buffer)"
RULE_PROFILE="$(config_value LUMINATE_RULE_PROFILE prod)"
ROUTE_SET=0
DEFAULT_PROVIDER_SET=0
UNAUTHENTICATED_SET=0

while [ "$#" -gt 0 ]; do
  case "$1" in
    --route) append_route "${2:?missing value}"; shift 2 ;;
    --default-provider) DEFAULT_PROVIDER="${2:?missing value}"; DEFAULT_PROVIDER_SET=1; shift 2 ;;
    --unauth-provider|--no-auth-provider) append_unauthenticated_provider "${2:?missing value}"; shift 2 ;;
    --port) PORT="${2:?missing value}"; shift 2 ;;
    --ui-port) UI_PORT="${2:?missing value}"; shift 2 ;;
    --bind-host) BIND_HOST="${2:?missing value}"; shift 2 ;;
    --public-host) PUBLIC_HOST="${2:?missing value}"; shift 2 ;;
    --scheme) PUBLIC_SCHEME="${2:?missing value}"; shift 2 ;;
    --public-url) PUBLIC_URL="${2:?missing value}"; shift 2 ;;
    --dashboard-url) DASHBOARD_URL="${2:?missing value}"; shift 2 ;;
    --token) TOKEN="${2:?missing value}"; shift 2 ;;
    --ui-username) UI_USERNAME="${2:?missing value}"; shift 2 ;;
    --ui-password) UI_PASSWORD="${2:?missing value}"; shift 2 ;;
    --mode) MODE="${2:?missing value}"; shift 2 ;;
    --redact) REDACT="${2:?missing value}"; shift 2 ;;
    --redact-traffic) REDACT_TRAFFIC="${2:?missing value}"; shift 2 ;;
    --stream-mode) STREAM_MODE="${2:?missing value}"; shift 2 ;;
    --rule-profile) RULE_PROFILE="${2:?missing value}"; shift 2 ;;
    --clean-findings) CLEAN_FINDINGS=1; shift ;;
    --uninstall) UNINSTALL=1; shift ;;
    -h|--help) usage; exit 0 ;;
    all) select_all_services; shift ;;
    gateway|dashboard) add_service "$1"; shift ;;
    -*) echo "error: unknown option $1" >&2; usage; exit 1 ;;
    *) echo "error: unknown service $1" >&2; usage; exit 1 ;;
  esac
done

if [ "$CLEAN_FINDINGS" -eq 1 ] && [ "$UNINSTALL" -eq 1 ]; then
  echo "error: --clean-findings and --uninstall cannot be used together" >&2
  exit 1
fi

[ "${#SELECTED_SERVICES[@]}" -gt 0 ] || select_all_services

validate_port "--port" "$PORT"
validate_port "--ui-port" "$UI_PORT"

case "$PUBLIC_SCHEME" in
  http|https) ;;
  *) echo "error: --scheme must be http or https" >&2; exit 1 ;;
esac
case "$MODE" in
  observe|enforce) ;;
  *) echo "error: --mode must be observe or enforce" >&2; exit 1 ;;
esac
case "$REDACT" in
  none|hash|mask) ;;
  *) echo "error: --redact must be none, hash, or mask" >&2; exit 1 ;;
esac
case "$REDACT_TRAFFIC" in
  none|rule|all) ;;
  *) echo "error: --redact-traffic must be none, rule, or all" >&2; exit 1 ;;
esac
case "$STREAM_MODE" in
  tee|buffer) ;;
  *) echo "error: --stream-mode must be tee or buffer" >&2; exit 1 ;;
esac
case "$RULE_PROFILE" in
  strict|balanced|dev|prod) ;;
  *) echo "error: --rule-profile must be strict, balanced, dev, or prod" >&2; exit 1 ;;
esac

if [ "$ROUTE_SET" -eq 1 ] && [ "$UNAUTHENTICATED_SET" -eq 0 ]; then
  UNAUTHENTICATED_PROVIDERS=""
fi
if [ "$ROUTE_SET" -eq 1 ] && [ "$DEFAULT_PROVIDER_SET" -eq 0 ]; then
  DEFAULT_PROVIDER=""
fi
if [ -n "$DEFAULT_PROVIDER" ]; then
  DEFAULT_PROVIDER="$(validate_provider "$DEFAULT_PROVIDER")"
fi
if [ "$UNINSTALL" -eq 0 ]; then
  validate_routes "$ROUTES"
  validate_default_provider "$DEFAULT_PROVIDER" "$ROUTES"
  validate_unauthenticated_providers "$UNAUTHENTICATED_PROVIDERS" "$ROUTES"
  UI_STORES="$(build_ui_stores "$ROUTES")"
fi
if [ -z "$UI_USERNAME" ]; then
  echo "error: --ui-username cannot be empty" >&2
  exit 1
fi
case "$UI_USERNAME" in
  *[!A-Za-z0-9._-]*)
    echo "error: --ui-username may contain only letters, digits, dot, underscore, and hyphen" >&2
    exit 1
    ;;
esac

case "$REQUIRE_USER_TOKEN" in
  true|True|TRUE|t|T|1) REQUIRE_USER_TOKEN=true ;;
  false|False|FALSE|f|F|0) REQUIRE_USER_TOKEN=false ;;
  *) echo "error: LUMINATE_REQUIRE_USER_TOKEN must be true or false" >&2; exit 1 ;;
esac
if [ "$REQUIRE_USER_TOKEN" = false ] && [ -z "$TOKEN" ]; then
  TOKEN="$(gen_token)"
fi
[ -n "$UI_PASSWORD" ] || UI_PASSWORD="$(gen_token)"
[ -n "$PUBLIC_URL" ] || PUBLIC_URL="$PUBLIC_SCHEME://$PUBLIC_HOST:$PORT"
[ -n "$DASHBOARD_URL" ] || DASHBOARD_URL="$PUBLIC_SCHEME://$PUBLIC_HOST:$UI_PORT"

if [ "$MODE" = "enforce" ] || [ "$REDACT_TRAFFIC" != "none" ]; then
  STREAM_MODE=buffer
fi

write_env() {
  local tmp
  tmp="$(mktemp "$REPO_DIR/.env.tmp.XXXXXX")"
  if [ -f "$ENV_FILE" ]; then
    awk '
      /^# Managed by .*install\.sh/ { next }
      /^(LUMINATE_AUTH_TOKEN|LUMINATE_REQUIRE_USER_TOKEN|LUMINATE_BIND_HOST|LUMINATE_PUBLIC_HOST|LUMINATE_PUBLIC_SCHEME|LUMINATE_PORT|LUMINATE_UI_PORT|LUMINATE_UI_USERNAME|LUMINATE_UI_PASSWORD|LUMINATE_MODE|LUMINATE_REDACT_STORAGE|LUMINATE_REDACT_TRAFFIC|LUMINATE_STREAM_MODE|LUMINATE_RULE_PROFILE|LUMINATE_PROVIDER_ROUTES|LUMINATE_DEFAULT_PROVIDER|LUMINATE_UNAUTHENTICATED_PROVIDERS|LUMINATE_UI_STORES|LUMINATE_PUBLIC_URL|LUMINATE_DASHBOARD_PUBLIC_URL)=/ { next }
      { print }
    ' "$ENV_FILE" > "$tmp"
  fi
  {
    echo "# Managed by install.sh. Keep this file private."
    append_env LUMINATE_AUTH_TOKEN "$TOKEN"
    append_env LUMINATE_REQUIRE_USER_TOKEN "$REQUIRE_USER_TOKEN"
    append_env LUMINATE_BIND_HOST "$BIND_HOST"
    append_env LUMINATE_PUBLIC_HOST "$PUBLIC_HOST"
    append_env LUMINATE_PUBLIC_SCHEME "$PUBLIC_SCHEME"
    append_env LUMINATE_PORT "$PORT"
    append_env LUMINATE_UI_PORT "$UI_PORT"
    append_env LUMINATE_UI_USERNAME "$UI_USERNAME"
    append_env LUMINATE_UI_PASSWORD "$UI_PASSWORD"
    append_env LUMINATE_MODE "$MODE"
    append_env LUMINATE_REDACT_STORAGE "$REDACT"
    append_env LUMINATE_REDACT_TRAFFIC "$REDACT_TRAFFIC"
    append_env LUMINATE_STREAM_MODE "$STREAM_MODE"
    append_env LUMINATE_RULE_PROFILE "$RULE_PROFILE"
    append_env LUMINATE_PROVIDER_ROUTES "$ROUTES"
    append_env LUMINATE_DEFAULT_PROVIDER "$DEFAULT_PROVIDER"
    append_env LUMINATE_UNAUTHENTICATED_PROVIDERS "$UNAUTHENTICATED_PROVIDERS"
    append_env LUMINATE_UI_STORES "$UI_STORES"
    append_env LUMINATE_PUBLIC_URL "$PUBLIC_URL"
    append_env LUMINATE_DASHBOARD_PUBLIC_URL "$DASHBOARD_URL"
  } >> "$tmp"
  chmod 600 "$tmp"
  mv "$tmp" "$ENV_FILE"
}

wait_health() {
  local port="$1"
  local label="$2"
  local host="${3:-127.0.0.1}"
  case "$host" in
    0.0.0.0) host=127.0.0.1 ;;
    ::) host='[::1]' ;;
    *:*) host="[$host]" ;;
  esac
  local attempt=1
  have curl || {
    echo "    curl not found; skipping $label health check"
    return 0
  }
  while [ "$attempt" -le 30 ]; do
    if curl -fsS -o /dev/null "http://$host:$port/healthz" 2>/dev/null; then
      echo "    $label healthy on $host:$port"
      return 0
    fi
    sleep 1
    attempt=$((attempt + 1))
  done
  echo "error: $label did not become healthy within 30 seconds" >&2
  return 1
}

deploy() {
  if [[ "$TOKEN" == lum_pat_* ]]; then
    echo "error: use personal tokens with client.sh and unset LUMINATE_AUTH_TOKEN before installing the server" >&2
    exit 1
  fi
  if [[ "$TOKEN" == replace-with-a-long-random-token || "$UI_PASSWORD" == replace-with-a-separate-long-random-password ]]; then
    echo "error: clear the example token and password in .env to generate private credentials" >&2
    exit 1
  fi
  require_docker
  write_env

  echo "==> Deploying Luminate"
  echo "    providers: $(provider_list "$ROUTES")"
  [ -n "$DEFAULT_PROVIDER" ] && echo "    default provider: $DEFAULT_PROVIDER"
  echo "    mode: $MODE  profile: $RULE_PROFILE  storage: $REDACT  traffic: $REDACT_TRAFFIC"
  echo "    services: ${SELECTED_SERVICES[*]}"
  echo "    building the Luminate image"
  (cd "$REPO_DIR" && docker compose -f "$COMPOSE_FILE" build "${SELECTED_SERVICES[0]}")
  echo "    starting services"
  (cd "$REPO_DIR" && docker compose -f "$COMPOSE_FILE" up -d --no-build "${SELECTED_SERVICES[@]}")

  service_selected gateway && wait_health "$PORT" "Gateway" "$BIND_HOST"
  service_selected dashboard && wait_health "$UI_PORT" "Dashboard" "$UI_BIND_HOST"

  echo
  echo "Luminate is deployed."
  service_selected gateway && echo "  Gateway:   $PUBLIC_URL"
  service_selected dashboard && echo "  Dashboard: $DASHBOARD_URL"
  service_selected dashboard && echo "  Login:     $UI_USERNAME / <LUMINATE_UI_PASSWORD from .env>"
  if service_selected gateway; then
    if [ "$REQUIRE_USER_TOKEN" = true ]; then
      echo "  Auth:      Personal tokens only. Generate one in the dashboard under Tokens."
    else
      echo "  Auth:      Proxy-Authorization: Bearer <personal token or shared token from .env>"
      [ -n "$UNAUTHENTICATED_PROVIDERS" ] && echo "  No auth:   $UNAUTHENTICATED_PROVIDERS"
    fi
  fi
  [ -n "$DEFAULT_PROVIDER" ] && service_selected gateway && echo "  Default:   $DEFAULT_PROVIDER handles unprefixed paths"
  service_selected gateway && echo "  Routes:    $PUBLIC_URL/<provider>/..."
  return 0
}

clean_findings() {
  require_docker
  echo "==> Clearing findings and requests"
  local was_running=0
  if (cd "$REPO_DIR" && docker compose -f "$COMPOSE_FILE" ps --status running -q gateway | grep -q .); then
    was_running=1
    (cd "$REPO_DIR" && docker compose -f "$COMPOSE_FILE" stop gateway >/dev/null)
  fi
  (cd "$REPO_DIR" && docker compose -f "$COMPOSE_FILE" build gateway >/dev/null)
  (cd "$REPO_DIR" && docker compose -f "$COMPOSE_FILE" run --rm --no-deps gateway -clean)
  if [ "$was_running" -eq 1 ]; then
    (cd "$REPO_DIR" && docker compose -f "$COMPOSE_FILE" up -d --no-build gateway >/dev/null)
    wait_health "$PORT" "Gateway"
  fi
  echo "Done. Rules and configuration were preserved."
}

uninstall() {
  require_docker
  export LUMINATE_AUTH_TOKEN="${LUMINATE_AUTH_TOKEN:-unused}"
  export LUMINATE_PROVIDER_ROUTES="${LUMINATE_PROVIDER_ROUTES:-openai=https://invalid.local}"
  export LUMINATE_DEFAULT_PROVIDER="${LUMINATE_DEFAULT_PROVIDER:-}"
  export LUMINATE_UNAUTHENTICATED_PROVIDERS="${LUMINATE_UNAUTHENTICATED_PROVIDERS:-}"
  export LUMINATE_UI_STORES="${LUMINATE_UI_STORES:-openai=/data/luminate/openai}"
  export LUMINATE_UI_USERNAME="${LUMINATE_UI_USERNAME:-admin}"
  export LUMINATE_UI_PASSWORD="${LUMINATE_UI_PASSWORD:-unused}"
  (cd "$REPO_DIR" && docker compose -f "$COMPOSE_FILE" down)
  echo "Luminate stopped. The data volume and .env remain."
}

if [ "$CLEAN_FINDINGS" -eq 1 ]; then
  clean_findings
elif [ "$UNINSTALL" -eq 1 ]; then
  uninstall
else
  deploy
fi
