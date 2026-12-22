# Luminate

> Inspect, govern, and understand LLM traffic from one gateway

[![Go 1.26.12+](https://img.shields.io/badge/Go-1.26.12%2B-00ADD8?logo=go)](https://go.dev/)
[![Docker Compose](https://img.shields.io/badge/Docker-Compose-2496ED?logo=docker&logoColor=white)](https://docs.docker.com/compose/)
[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](LICENSE)

Luminate is an open-source, self-hosted security gateway for AI clients
and model providers. It inspects prompts, tool calls and responses locally
in Go. Operators can test custom regex rules, review findings and trace
sessions in the dashboard. Give each client a personal gateway token so
team members can review their own sessions while the local administrator
manages policy across all providers.

Route requests to OpenAI, Anthropic, Ollama, LM Studio, vLLM or any HTTP
endpoint that supports your client's native API. Detection requires no
model download or separate inference credentials.

**Default behavior** — The gateway inspects requests before forwarding and
buffers responses, including SSE and NDJSON, before delivery. A block rule
returns HTTP 403. A client sees the first response byte only after the
complete body passes inspection. Each body is limited to 10 MiB by default.
Stored evidence is masked independently of network enforcement.

[Quick start](#quick-start) · [Dashboard roles](#dashboard-roles-and-data-access) · [GitHub and Google setup](#optional-github-and-google-sign-in) · [Personal tokens](#personal-tokens) · [Configuration](#configuration) · [Performance](PERFORMANCE.md)

### Dashboard Overview

[![Admin dashboard with findings, sessions, blocked inspections, data volume, users, severity, policy actions, recent account activity and review quality](images/dashboard.png)](images/dashboard.png)

In this sample, 6 of 8 approved users have traffic. The gateway recorded
1,168 inspections across 267 sessions and blocked 65 inspections. Select a
severity or action to see its findings, or follow an account to its sessions.

[Users](#dashboard-roles-and-data-access) · [Token management](#personal-tokens) · [Session trace](#activity-tracing)

_All screenshots use synthetic traffic, accounts and public token IDs. Select an image to open it at full resolution._

## Why Luminate

- **One gateway, many providers** — route by URL prefix or configure a default
  provider for clients with fixed base URLs.
- **Bidirectional inspection** — scan request and response bodies while
  preserving provider-native payloads and reassembling streamed text for inspection.
- **116 built-in detectors** — cover PII, credentials, insecure code, security
  tooling, compromised packages, compliance terms, and prompt injection.
- **Activity tracing** — reconstructs a session's causal chain (prompt → tool
  call → tool result → next prompt) and anchors findings to the exact step
  they occurred in, not just the request they came from.
- **Context-aware findings** — validation, confidence scoring, fingerprints,
  and environment profiles reduce common regex false positives.
- **Observe or enforce** — log matches, block violations, or redact content
  before it reaches the model or client.
- **Privacy-aware evidence** — mask, hash, or retain finding evidence according
  to your data-handling requirements.
- **Production-minded operations** — authentication, rate limiting, bounded
  stores, health checks, hardened containers, and SIEM/Datadog forwarding.

## How It Works

```mermaid
flowchart LR
    C[LLM clients<br/>Claude Code · Codex · Cline · Roo · Magnify CLI · etc.] -->|Provider-native request| G[Gateway<br/>Authenticate · rate limit · route]
    G --> I[Request inspection<br/>Log · Redact · Block]
    I --> P[Model provider<br/>Hosted or local]
    P --> O[Response inspection<br/>Log · Redact · Block]
    O --> C
    I -. findings .-> S[(Per-provider store)]
    O -. findings .-> S
    S --> D[Authenticated dashboard]
    G -. optional events .-> M[SIEM / Datadog]
```

Clients keep using the selected provider's paths and request schema.

## Feature Overview

| Capability | What the gateway provides |
|---|---|
| Routing | Named provider routes, prefix stripping, and an optional default route |
| Inspection | Request and response scanning, including streamed-response tee inspection |
| Detection | 116 built-ins, contextual validation, confidence scoring, and occurrence correlation |
| Policy | Per-rule `log`, `block`, and `redact` actions; observe and enforce modes |
| Privacy | Masked, hashed, or readable stored evidence; independent traffic redaction |
| Investigation | Summary charts, quality metrics, analyst review, sessions, an activity trace per session, retained filters, and cross-links |
| Gateway access | Personal tokens, a shared token, optional route exemptions and a personal-token-only mode |
| Dashboard access | Local administrator, HTTP Basic for scripts and optional GitHub or Google users with personal traffic views |
| Account management | Approved users, activity by account, token expiry and individual revocation |
| Administration | Custom rule testing and CRUD, bulk actions on rules and findings, built-in state, and audit history |
| Integrations | Claude Code and Codex helpers, generic JSON events, and Datadog Logs |
| Operations | Authentication, rate limits, trusted proxies, health checks, limits, and timeouts |
| Deployment | Hardened Docker Compose services with persistent per-provider storage |

The Docker deployment runs two services:

| Service | Default address | Purpose |
|---|---|---|
| `gateway` | `http://127.0.0.1:7080` | Single LLM traffic endpoint |
| `dashboard` | `http://127.0.0.1:9090` | Dashboard with role-based access |

## Requirements

- Linux or macOS
- Docker Engine with Docker Compose v2
- Bash 3.2 or newer
- `curl` for installer health checks
- Python 3 when using the Claude Code client helper

For local development without Docker, use Go 1.26.12 or newer. Earlier Go
1.26 patch releases contain standard-library vulnerabilities reachable through
the HTTP proxy and dashboard.

## Quick Start

Configure provider routes behind the shared gateway:

```bash
./install.sh \
  --route openai=https://api.openai.com \
  --route anthropic=https://api.anthropic.com \
  --route openrouter=https://openrouter.ai
```

For a local model, choose one of these examples. Passing `--route` replaces
the saved route list. Supply all desired routes in a single invocation.

```bash
./install.sh --route ollama=http://host.docker.internal:11434
./install.sh --route vllm=http://host.docker.internal:8000
./install.sh --route lmstudio=http://host.docker.internal:1234
```

For clients that can only use `http://127.0.0.1:7080` and cannot send custom
headers, the following example exempts the default provider from gateway
authentication. **Use this only on a trusted, restricted network.** The
exemption also applies to paths that match no configured provider prefix.

```bash
./install.sh \
  --route openai=https://api.openai.com \
  --route lmstudio=http://host.docker.internal:1234 \
  --default-provider lmstudio \
  --no-auth-provider lmstudio
```

The first run creates `.env`, generates gateway and dashboard credentials,
builds `luminate-oss:latest`, starts both services, and waits for health checks.
Open [the dashboard](http://127.0.0.1:9090/login) and sign in with the local
credentials from `.env`.

- **Single operator** — Open **Tokens** and [create a personal token](#personal-tokens)
  for each client, or use the generated shared token with [client.sh](#client-helpers).
- **Team** — [Enable GitHub or Google](#optional-github-and-google-sign-in),
  enroll users and have each person create their own tokens. Verify attribution
  before [requiring personal tokens](#require-personal-tokens-for-all-model-traffic).
  Keep the server's `.env` private, including the local admin password.

Subsequent rebuilds use `.env`.

```bash
./install.sh
```

### Rebuild After Configuration Changes

The installer reads and updates `.env`. Use `./install.sh gateway` for changes
to gateway policy or authentication and `./install.sh dashboard` for dashboard
changes. Run `./install.sh` for both services after changing provider routes
so the dashboard receives the updated store mapping.

To apply just the dashboard settings without rewriting `.env`, run the
following commands from the repository root. The first command checks the
Compose configuration without printing secrets. Recreating the dashboard
ends existing sessions and leaves the gateway running.

```bash
docker compose config --quiet
docker compose up -d --no-deps --force-recreate dashboard
docker compose ps dashboard
```

If the image predates a source change, use the [rebuild command](#rebuild-source-changes-without-modifying-env)
first. A container restart alone does not load new environment variables.

## Dashboard sign-in

A fresh installation supports **username and password**. You can add
**GitHub**, **Google**, or both on the same sign-in page. The configured
local account is the only **Admin**, even if you change its username.
Each approved GitHub or Google identity has the **User** role.

| Sign-in method | What to configure | Where it works |
|---|---|---|
| Local username and password | Required `LUMINATE_UI_USERNAME` and `LUMINATE_UI_PASSWORD` | Browser and HTTP Basic clients |
| GitHub | OAuth App credentials and approved numeric user IDs | Browser |
| Google | Web application credentials and approved subject IDs with verified email | Browser |

Dashboard sign-in is independent of [gateway authentication](#authentication).
The gateway still uses `Proxy-Authorization` on port 7080. Dashboard credentials
and OAuth tokens do not authorize model requests. Once signed in, create a
[personal gateway token](#personal-tokens) for each client.

### Dashboard roles and data access

| Area | Local admin | GitHub or Google user |
|---|---|---|
| Dashboard and `/api/summary` | All traffic | Personal statistics and activity only |
| Findings | View and review all findings, including bulk actions | Read findings and review status for own traffic |
| Sessions, inspections and traces | All accounts and providers | Own traffic only |
| Tokens | View and revoke any active token, create own tokens | See, create and revoke own tokens |
| Users | Search approved GitHub and Google accounts and inspect their activity | No access |
| Rules | View, test and manage rules | No access |

The server matches the identity from sign-in to the owner of the personal
gateway token used for each inspection. GitHub and Google accounts are
separate even if they share an email address or numeric ID. Direct links,
filters and summary counts follow the same access rules. Only administrators
can submit reviews because false-positive feedback changes future detection
across the provider.

The admin dashboard shows the number of approved users and the five accounts
with the most recent inspections. Open **Users** to search by provider or ID.
Select a session, finding or token count to see the matching records. Last
inspection reflects retained gateway activity. Active token counts update
when a token expires or is revoked.

[![Users directory with GitHub and Google identities, session and finding counts, active tokens and last inspection times](images/users.png)](images/users.png)

In **Users**, the first account has three active tokens. Select its **3**
to inspect those clients, or **99** to see sessions across all its tokens.
An account with no activity can still sign in and create a token.

The directory includes approved accounts with no traffic. It excludes the
local admin, shared credentials and removed accounts. To change membership,
[edit the provider allowlists](#3-enroll-and-verify-each-account) and recreate
the dashboard. The admin can still find removed accounts in retained traffic.

**Upgrading an existing dashboard** removes admin privileges from all external
accounts. Each user needs a [personal gateway token](#personal-tokens)
to see activity. Shared, anonymous, local-admin and unattributed historical
traffic is visible only to the admin. Revoking a token preserves its owner's
access to retained history. To require attribution for all new model traffic,
[enable personal tokens for all routes](#require-personal-tokens-for-all-model-traffic).

### Test local password login

Open [the dashboard login page](http://127.0.0.1:9090/login) on the Docker
host. Use the username and generated password in your private `.env`. The
installer defaults to `admin` and generates a password if one is absent.
Keep both settings when adding OAuth. Use **Sign out** before testing each
additional account.

For an API check, the first request should print `401`. The second prompts
for the local password and returns aggregate JSON. Replace `admin` if you
changed the username.

```bash
curl -sS -o /dev/null -w '%{http_code}\n' http://127.0.0.1:9090/api/summary
curl -fsS --user admin http://127.0.0.1:9090/api/summary
```

Use `GET /healthz` for unauthenticated liveness checks. Basic requests
consume the same sign-in budget as password submissions and OAuth code
exchanges. The dashboard allows ten initial attempts and restores one
attempt every six seconds.

### Optional GitHub and Google sign-in

#### 1. Register the applications

For local testing, use `http://127.0.0.1:9090` consistently in the browser,
the provider consoles and `.env`. If the browser runs on another computer,
use the [remote HTTPS setup](#dashboard-login-and-upstream-nginx) instead.

| Provider | Local callback to register | Example HTTPS callback |
|---|---|---|
| GitHub | `http://127.0.0.1:9090/login/github/callback` | `https://dashboard.example.com/login/github/callback` |
| Google | `http://127.0.0.1:9090/login/google/callback` | `https://dashboard.example.com/login/google/callback` |

- **GitHub** — [Register a dedicated OAuth App](https://github.com/settings/applications/new).
  Set the homepage to the dashboard origin and the authorization callback
  URL to the GitHub entry above. Register the app, copy its client ID and
  generate a client secret. See the [GitHub setup guide](https://docs.github.com/en/apps/oauth-apps/building-oauth-apps/creating-an-oauth-app).
- **Google** — In [Google Cloud](https://console.cloud.google.com/auth/clients),
  choose a project and configure [Branding and Audience](https://developers.google.com/workspace/guides/configure-oauth-consent).
  For an external app in testing, add your test account under **Audience**.
  Create an [OAuth client](https://developers.google.com/identity/protocols/oauth2/web-server)
  of type **Web application**. Add the Google callback under **Authorized
  redirect URIs** and save the client ID and secret. The dashboard requests
  `openid email` and checks that Google verified the email address.

#### 2. Configure the dashboard

Edit the existing keys in `.env` and add missing ones from [`.env.example`](.env.example).
Keep your existing gateway settings and local login credentials. For a
local-only test, use the following settings. Binding to loopback removes
direct dashboard access from other machines.

```dotenv
LUMINATE_UI_BIND_HOST=127.0.0.1
LUMINATE_UI_PORT=9090
LUMINATE_DASHBOARD_PUBLIC_URL=http://127.0.0.1:9090
LUMINATE_UI_COOKIE_SECURE=

LUMINATE_UI_GITHUB_CLIENT_ID=
LUMINATE_UI_GITHUB_CLIENT_SECRET=
LUMINATE_UI_GITHUB_ALLOWED_IDS=

LUMINATE_UI_GOOGLE_CLIENT_ID=
LUMINATE_UI_GOOGLE_CLIENT_SECRET=
LUMINATE_UI_GOOGLE_ALLOWED_IDS=
```

Fill in both client fields for each provider you want to test. Leave the ID
lists empty for first-time enrollment. Leave all three fields blank for a
disabled provider. Partial credentials or a list without credentials prevent
the dashboard from starting. Keep secrets in `.env` and out of Git.

```bash
chmod 600 .env
docker compose config --quiet
docker compose up -d --build --no-deps dashboard
docker compose ps dashboard
```

#### 3. Enroll and verify each account

1. Open [the login page](http://127.0.0.1:9090/login) or your HTTPS dashboard.
   Confirm that the password form and the configured provider buttons appear.
2. Choose **Continue with GitHub** and complete authorization. With an empty
   allowlist, **access denied is expected**. The page shows your numeric
   GitHub user ID. Repeat with **Continue with Google** to get your
   [Google subject ID](https://developers.google.com/identity/openid-connect/openid-connect)
   (`sub`). No dashboard session is created for an unapproved account.
3. Verify each ID with the intended user over a trusted channel.
   Replace the examples below with approved IDs, separated by commas.
   Use the ID alone, without a provider prefix, username, email or wildcard.

```dotenv
LUMINATE_UI_GITHUB_ALLOWED_IDS=12345678,87654321
LUMINATE_UI_GOOGLE_ALLOWED_IDS=123456789012345678901
```

[Recreate the dashboard](#rebuild-after-configuration-changes), then sign in
with each provider and the local password in turn. Sign out between tests.
The dashboard and audit entries identify external users as `github:<id>`
or `google:<sub>`. Check that external accounts show **User** and have no
Rules link. Confirm that an unlisted account still receives a denial.

**Remove an account** by deleting its ID from the allowlist and recreating
the dashboard. To disable a provider, clear its client ID, secret and allowed
IDs together. Check that the dashboard starts successfully. At startup it
revokes tokens for removed identities, including the previous local account
if you renamed the admin. Re-adding an ID restores access to retained history
and requires issuing fresh tokens.

Editing the file alone leaves the running services unchanged. For immediate
revocation of a specific device, use **Tokens → Revoke**. Rotate the shared
credential separately if the departing user knew it. Recreating the dashboard
ends all dashboard sessions. Signing out leaves the provider's own browser
session active.

### Dashboard Login and Upstream Nginx

For a dashboard served through a same-host HTTPS reverse proxy, keep the raw
port private. Replace the example hostname with your browser-facing hostname
and register the matching HTTPS callbacks in the provider consoles.

```dotenv
LUMINATE_UI_BIND_HOST=127.0.0.1
LUMINATE_UI_PORT=9090
LUMINATE_DASHBOARD_PUBLIC_URL=https://dashboard.example.com
LUMINATE_UI_COOKIE_SECURE=true
```

- Use the exact public origin, including any nonstandard port. Omit paths,
  queries and fragments. An HTTPS public URL enables Secure cookies by
  default. Remove any old `false` override. OAuth permits HTTP only on
  loopback, including `localhost`.
- Terminate TLS at the reverse proxy. The public URL controls callbacks and
  cookie security. It does not install a certificate or enable a TLS listener.
  Preserve the browser host with `proxy_set_header Host $http_host;`, pass
  cookies and query strings, and forward the entire site at `/`, including
  `/login/`, `/logout`, `/api/` and assets. Exclude callback query strings
  from access logs because they contain authorization codes.
- If nginx runs on a different host, set `LUMINATE_UI_BIND_HOST` to a private
  or VPN interface reachable only from the proxy or admin network. A proxy
  on the same Docker network can use `http://dashboard:9090`. Dashboard
  binding is independent of `LUMINATE_BIND_HOST`.
- Apply the changes by [recreating the dashboard](#rebuild-after-configuration-changes).
  Open the HTTPS URL to sign in. Protect the local password separately
  because provider MFA only applies to provider sign-in.

### Sign-in troubleshooting

| Symptom | What to check |
|---|---|
| Only the password form appears | Confirm both client fields are set for the provider. Rebuild the dashboard if the image predates OAuth support. |
| Dashboard fails to start | Inspect `docker compose logs --tail=50 dashboard` locally. Check required local credentials, complete provider settings and the public URL. |
| Provider reports a redirect mismatch | Compare the scheme, host, port and full callback path exactly. Keep `localhost` and `127.0.0.1` distinct. |
| Invalid or expired sign-in request | Start again in the same browser and finish within five minutes. Check cookies, proxy forwarding and the browser hostname. |
| Provider accepts the login but the dashboard denies access | Check the ID against the correct provider list and recreate the dashboard after editing `.env`. |
| HTTP 429 | Wait for the sign-in budget to refill. Check for frequent Basic Auth polling. |

The dashboard uses single-use, browser-bound OAuth state and PKCE. It
discards provider access tokens after fetching identity. Browser sessions
last eight hours and use host-only, HttpOnly, SameSite=Lax cookies. HTTPS
sessions also use the Secure flag and `__Host-` prefix. Login forms use
signed CSRF tokens, and authenticated forms use session-bound tokens.

### Rebuild Source Changes Without Modifying `.env`

HTML, CSS, and JavaScript are embedded in the Go binary. Reloading the browser
or restarting an existing container does not apply source changes. To rebuild
only the dashboard without restarting the gateway or rewriting `.env`:

```bash
docker compose up -d --build --no-deps dashboard
```

For gateway changes, replace `dashboard` with `gateway`. To rebuild both
services, run `docker compose up -d --build`. These commands preserve the
data volume and read the existing `.env` without changing it.

## Routing

Provider-prefixed paths select the upstream provider. The gateway strips the
provider segment before forwarding:

| Gateway URL path | Provider | Upstream path |
|---|---|---|
| `/openai/v1/responses` | `openai` | `/v1/responses` |
| `/anthropic/v1/messages` | `anthropic` | `/v1/messages` |
| `/ollama/api/chat` | `ollama` | `/api/chat` |
| `/lmstudio/v1/chat/completions` | `lmstudio` | `/v1/chat/completions` |
| `/vllm/v1/chat/completions` | `vllm` | `/v1/chat/completions` |

If `LUMINATE_DEFAULT_PROVIDER=lmstudio`, unprefixed paths such as
`/v1/chat/completions` route to `lmstudio`. Provider-prefixed paths continue to
work normally.

The selected upstream must understand the client's path and request schema.
Without a default provider, an authenticated request to an unknown prefix
returns HTTP 404. Provider names are unique after conversion to lowercase.
Use 1–64 ASCII letters, digits, hyphens or underscores. `all` and `healthz`
are reserved. When replacing routes with `--route`, repeat any desired
`--default-provider` and `--no-auth-provider` options in the same command.

## Authentication

For browser login and the summary API, see [Dashboard sign-in](#dashboard-sign-in).
The gateway reads its bearer token from the `Proxy-Authorization` header.

```text
Proxy-Authorization: Bearer <personal or shared gateway token>
```

The upstream provider credential stays in its usual header, such as
`Authorization` or `x-api-key`. The gateway removes `Proxy-Authorization` before
forwarding. Browsers share cookies across ports on the same host. To keep
dashboard sessions private, the gateway strips `Cookie` headers from provider
requests and `Set-Cookie` headers from provider responses. Use header-based
provider authentication.

### Which credentials work?

The table assumes the standard Compose deployment with a shared token
configured. The gateway checks exactly one `Proxy-Authorization` header
when supplied. A valid credential lets the request proceed to inspection
and provider authentication.

| Gateway credential | Standard route | Exempt route | `LUMINATE_REQUIRE_USER_TOKEN=true` |
|---|---|---|---|
| Active personal token | Token owner | Token owner | Token owner |
| Valid shared token | `shared` | `shared` | HTTP 407 |
| No header | HTTP 407 | `anonymous` | HTTP 407 |
| Invalid, expired, revoked or duplicate credential | HTTP 407 | HTTP 407 | HTTP 407 |

An exemption applies to every request routed to that provider, including
unprefixed requests when it is the default. Use exemptions only for private
services with separate network controls. Both services expose `/healthz`
without authentication.

### Personal tokens

1. Upgrade both services with `./install.sh all`. Compose shares the token registry
   automatically. For native deployments, point both processes at the same
   `LUMINATE_DB` directory and run one dashboard writer.
2. Sign in to the dashboard with GitHub, Google or the local password. Open
   **Tokens**, name the client and select **Generate token**.
3. Copy the secret before leaving the page. Set **the client's**
   `LUMINATE_AUTH_TOKEN` to this value. Keep personal tokens out of the server
   `.env`. Use HTTPS for remote dashboard and gateway connections.

For example, configure Codex from Bash without putting the secret in shell
history. Replace the URL with your gateway's public address.

```bash
read -rs -p 'Personal gateway token: ' LUMINATE_AUTH_TOKEN
printf '\n'
LUMINATE_AUTH_TOKEN="${LUMINATE_AUTH_TOKEN:?A personal token is required}" \
  ./client.sh --url https://gateway.example.com codex
unset LUMINATE_AUTH_TOKEN
```

The helper saves the token in the [client configuration](#client-helpers).
Other clients can send it directly in `Proxy-Authorization`. A gateway token
cannot sign in to the dashboard. Anyone holding it can make gateway requests
attributed to its owner, so issue a separate token per device and keep it private.

Open **Sessions** or **Findings** beside an active token to see its traffic.
The gateway records `gateway_user` and a public `gateway_token_id` on input
and output inspections and their findings. Search for `user:github:12345`,
`user:google:12345`, `user:local:admin` or `token:<public ID>` for an exact
match. GitHub uses the numeric user ID and Google uses the subject ID.
The reviewer is recorded separately. Older records remain unattributed.

[![Admin Tokens page filtered to one GitHub account with three clients, public IDs, expiry dates, traffic links and revoke buttons](images/tokens.png)](images/tokens.png)

The account filter applies to the list. **Generate token** always issues a
token for the signed-in account, even when an admin is viewing another user.
The public ID links traffic to the client and cannot authenticate requests.

- **Lifetime** — Each account can have 20 active tokens. Each expires 90 days
  after creation and survives sign-out and service restarts. The list shows
  dates in UTC. Names must contain 1–64 bytes after trimming.
- **Rotation** — Generate a replacement, update the client, send a model
  request and check **Sessions** beside the new public ID. Revoke the old
  token. At the limit, revoke an unused token first.
- **Lost secret** — Revoke it and create a new one. The dashboard displays
  the secret once. Revocation takes effect on subsequent gateway requests
  without a restart and preserves retained traffic.

### Require personal tokens for all model traffic

First issue tokens and confirm each client appears under the expected
account in **Sessions**. Include automated clients and any previously
exempt provider. Clients that cannot send a custom header will lose access.

Set `LUMINATE_REQUIRE_USER_TOKEN=true` in the server's `.env` and run
`./install.sh gateway`. The server's shared `LUMINATE_AUTH_TOKEN` may be
empty in this mode. To apply and save the setting from Bash instead, run
`LUMINATE_REQUIRE_USER_TOKEN=true ./install.sh gateway`.

Verify the change locally with the configured provider prefix. The first
request should return `200` and the second `407`, even for an exempt route.

```bash
curl -sS -o /dev/null -w '%{http_code}\n' http://127.0.0.1:7080/healthz
curl -sS -o /dev/null -w '%{http_code}\n' http://127.0.0.1:7080/openai/v1/models
```

Then send a normal model request with a personal token and the upstream API
key. Refresh **Sessions** and check the account and public token ID.

To restore mixed access, review the saved shared token and provider exemptions
first. Setting the flag to `false` and rerunning `./install.sh gateway`
reactivates both. The installer generates a shared token if the value is empty.

### Troubleshoot gateway access

| Symptom | What to check |
|---|---|
| HTTP 400 about gateway credentials | Send a personal token only in `Proxy-Authorization: Bearer …`. The gateway rejects its prefix in `Authorization`, `x-api-key` or `X-Luminate-Session-ID`. |
| HTTP 407 | Check for a missing or duplicate header, expiry, revocation, or a shared token in personal-only mode. Ensure any reverse proxy passes the header through. |
| Gateway accepts the request but the provider rejects it | Check the upstream API key, provider URL and model permissions. A gateway token provides no provider credentials. |
| Signed in but no personal activity | Make a request with a token issued by that same account. Check the provider directory in `LUMINATE_UI_STORES` and refresh the page. |
| New tokens fail across services | Check that both services use the same `LUMINATE_DB`. The dashboard must be able to write the [token registry](#storage) and the gateway must be able to read it. |
| Installer rejects a personal token | Unset the client's `LUMINATE_AUTH_TOKEN` in the server shell and remove any personal token from the server's `.env`. |

### Session Correlation

Set `X-Luminate-Session-ID` on gateway requests to group multiple model turns
into one dashboard session. Each provider and token has a separate session
history, even when two clients reuse the same session ID or response ID.
The gateway records this header but removes it before
forwarding upstream. If the header is absent, the gateway recognizes top-level
`session_id`, `conversation_id`, or `thread_id` JSON fields. OpenAI Responses
turns linked with `previous_response_id` are also combined, including from
persisted records after a restart. Otherwise, the single request/response
transaction becomes its own session.

Every transaction receives a separate `transaction_id`, shared by its request
and response inspection records. Findings remain attached to the exact
inspection where they occurred; repeated fingerprints are retained as new
occurrences so session and request counts stay aligned.

### LM Studio Client Returns HTTP 407

With `LUMINATE_REQUIRE_USER_TOKEN=true`, every model route requires a
personal token. The exemption below works only with the flag set to `false`
and the gateway header omitted entirely.

An LM Studio-compatible client commonly sends requests to the unprefixed
`http://127.0.0.1:7080/v1/chat/completions` URL and may not support the
`Proxy-Authorization` header. If it receives:

```text
HTTP 407: {"error":"proxy authentication required"}
```

make `lmstudio` the provider for unprefixed paths and allow that provider to
bypass gateway authentication:

```bash
./install.sh \
  --default-provider lmstudio \
  --no-auth-provider lmstudio \
  gateway
```

This preserves provider routes already stored in `.env`, rebuilds the gateway,
and recreates its container. The equivalent `.env` settings are:

```dotenv
LUMINATE_DEFAULT_PROVIDER='lmstudio'
LUMINATE_UNAUTHENTICATED_PROVIDERS='lmstudio'
```

If you edit those values directly, apply them with `./install.sh gateway`.
Only disable gateway authentication for a local or otherwise network-protected
provider. Alternatively, keep authentication enabled and configure the client
to send `Proxy-Authorization: Bearer <LUMINATE_AUTH_TOKEN>`.

## Client Helpers

`client.sh` resolves the gateway token in this order — `--token`, the
`LUMINATE_AUTH_TOKEN` environment variable, then the repository's `.env`.
Use the [hidden prompt example](#personal-tokens) to keep the token out of
shell history. When the helper sees `LUMINATE_REQUIRE_USER_TOKEN=true`,
it requires a token with the `lum_pat_` prefix. The gateway checks validity,
expiry and revocation.

The gateway URL comes from `--url`, then `LUMINATE_PUBLIC_URL` in the
environment or `.env`, then `http://HOST:PORT`. Use `--url` to override a
saved URL. A client-specific URL overrides the generated provider path.

| Client | Files updated | Options |
|---|---|---|
| Claude Code | `~/.claude/settings.json` stores the base URL and custom header | `--claude-provider`, `--claude-url`, `--settings` or `CLAUDE_SETTINGS` |
| Codex | `$CODEX_HOME/config.toml` stores the provider and header. `luminate.config.toml` selects the profile. `CODEX_HOME` defaults to `~/.codex`. | `--codex-provider`, `--codex-url` including `/v1`, `--codex-model` |

Claude Code with an Anthropic-compatible route:

```bash
./client.sh claude
```

Codex with an OpenAI Responses-compatible route:

```bash
export OPENAI_API_KEY=sk-...
./client.sh codex
codex --profile luminate
```

Override route names or URLs with:

```bash
./client.sh --claude-provider anthropic claude
./client.sh --codex-provider openai codex
./client.sh --codex-url http://127.0.0.1:7080/lmstudio/v1 codex
```

The script creates private backups before changing files. Backups can contain
tokens, including after uninstall. Run the corresponding command below to
remove the active settings.

```bash
./client.sh --uninstall claude
./client.sh --uninstall codex
```

## Policy

All 116 built-ins start enabled. Eight high-risk command rules default to
`block` and the remaining 108 default to `log`. New installations use
`LUMINATE_MODE=enforce` and `LUMINATE_STREAM_MODE=buffer`. Existing configuration
values take precedence. To monitor without blocking, set `LUMINATE_MODE=observe`.
For live delivery in observe mode, also set `LUMINATE_STREAM_MODE=tee`. This
allows output to reach the client before inspection and limits response capture.

### Add a custom regex

1. Open **Rules** and select **New Custom Rule** (+).
2. Choose a provider or all providers. Enter a name and a Go regular expression
   such as `(?i)\bACME-[0-9]{4}\b`.
3. Enter `Acme-1234` in **Sample Text** and click **Test Pattern**. Choose
   `log` to record matches or `block` to reject matching prompts and responses.
   For `redact`, enable `LUMINATE_REDACT_TRAFFIC=rule` on the gateway.
4. Click **Create Rule**. Changes apply on the next inspection without a restart.
   Open **Findings** to review the matched activity and direction.

The tester runs on the sample as entered. Live rules run on a normalized text
view that includes field labels and activity boundaries. Use word boundaries
for tokens inside JSON. Anchors such as `^` and `$` refer to the inspection
text, which can contain multiple fields. Custom patterns bypass built-in
confidence filtering. Explicit analyst feedback still applies.

### Detection Coverage

Findings include the rule, source, severity, action, reason and a stable
fingerprint for correlation and analyst feedback. Built-ins also report
confidence. Repeated occurrences remain separate findings. The built-in
library covers the following categories.

| Category | Examples |
|---|---|
| PII | Email, SSN, payment card, phone, IBAN, passport, bank routing, crypto address |
| Credentials and secrets | AWS, GitHub, Slack, Stripe, OpenAI, Anthropic, GCP, JWT, private keys, passwords, connection strings |
| Security vulnerabilities | Injection-prone code, SSRF, XXE, weak crypto, unsafe deserialization, open redirects |
| Security tooling | Exploit, scanner, reverse-shell, credential-dumping, and reconnaissance indicators |
| Dangerous commands | Pipe-to-shell execution, destructive Git/shell operations, credential exfiltration, and local probing |
| Software supply chain | Compromised and typosquatted package names |
| Compliance | HIPAA, PCI DSS, GDPR, SOC 2, and regulated-data indicators |
| Prompt injection | Instruction override, role manipulation, jailbreak, context escape, prompt leakage, exfiltration |

The gateway validates structured matches and considers surrounding context,
code/documentation signals, placeholders, entropy, and imperative language.
The default email rule reports bulk exposure (at least two distinct addresses),
while explicit block/redact policy still applies to a single address. IPv6
documentation/reserved literals and protected CORS/path-traversal examples are
filtered before findings are recorded.

For built-in log rules, the `prod`, `balanced`, and `dev` profiles distinguish
common developer activity from security events. This includes Go module paths,
method calls that resemble tokens, relative imports, and Git safety warnings.
A UUID in a session correlation field is treated differently from a session
cookie in message text. Use `strict` to skip these additional checks. Custom
rules and explicit blocking or redaction keep their configured behavior.
In masked storage mode, suppressed PII and credential candidates still get
masked in nearby evidence. These checks apply to new inspections and leave
existing findings and reviews in place.

Provider JSON is decoded into a schema-neutral inspection view with JSON-path
and message-role metadata held separately from payload text. Tags in the payload
cannot override that metadata. The gateway treats absent roles as untrusted.
Strings, numbers, booleans, and null values are inspected, including escaped
slashes and Unicode surrogate pairs. SSE and NDJSON fragments are reassembled by logical path,
including choice, tool and content-block indexes. The scanner checks long fields
and reassembled text for one layer of plausible base64, hex or percent-encoded
text. It does not interpret pixels, audio, arbitrary binary attachments, or the
meaning of natural language. Encoded-text detection uses length and printable
text thresholds and cannot catch every encoding.
Original bytes remain unchanged unless policy redaction is enabled; decoded
redaction spans map back to wire values, and overlapping spans are merged.

Documentation/source markers and confidence heuristics do not suppress explicit
block or redaction policy. Structural validators and explicit analyst
false-positive dispositions still apply. Private-key detection covers the
complete PEM block, not just its header.

| Setting | Values | Behavior |
|---|---|---|
| `LUMINATE_MODE` | `observe`, `enforce` | `enforce` rejects `block` action matches |
| `LUMINATE_REDACT_STORAGE` | `none`, `mask`, `hash` | Controls stored evidence |
| `LUMINATE_REDACT_TRAFFIC` | `none`, `rule`, `all` | Controls traffic redaction before forwarding |
| `LUMINATE_STREAM_MODE` | `tee`, `buffer` | Streams live or buffers before delivery |
| `LUMINATE_RULE_PROFILE` | `strict`, `balanced`, `dev`, `prod` | Tunes confidence filtering |

`enforce` mode and any traffic redaction mode force buffered responses so
blocking and redaction decisions happen before bytes leave the gateway. In those
modes, inspection failures fail closed with `503`.
This includes invalid active regexes, malformed structured payloads, and
inspection-budget exhaustion: 128 nesting levels, 25,000 JSON nodes (or stream
fragments), 4 KiB paths, 32 MiB expanded inspection text, 1,000 candidates per
rule, and 10,000 retained matches overall. Observe mode does not report forwarded
traffic as blocked; `would_block` records the policy decision separately.

Rule actions:

| Action | Behavior |
|---|---|
| `log` | Record a finding and allow traffic |
| `block` | Reject matching traffic in `enforce` mode |
| `redact` | Scrub the match when traffic redaction is `rule` |

Traffic redaction `all` scrubs every retained match regardless of rule action.

## Storage

The Compose project and image are named `luminate-oss`. Both services mount
the same volume at `/data/luminate`. Native deployments default to
`~/.luminate-oss`. Set the same absolute `LUMINATE_DB` on both processes,
especially if they run as different operating system users.

The dashboard writes `gateway_tokens.json` in the **shared root**. It stores
SHA-256 hashes of random bearer secrets, public token IDs, owners, client
names and creation and expiry times. The gateway reads updates on subsequent
personal-token requests. A missing or unreadable registry prevents personal
authentication. Protect backups of this file. Restoring an older copy can
restore previously revoked tokens that have yet to expire.

Each provider has a separate directory under `/data/luminate/<provider>`.
Point `LUMINATE_UI_STORES` at those directories so the dashboard can read
traffic and manage rules.

| File | Contents | Retention cap |
|---|---|---:|
| `rules.json` | Built-in and custom policy rules | Unbounded |
| `rule_audit.json` | Dashboard rule changes | 1,000 entries |
| `traffic.jsonl` | Atomic request/response inspections with their finding occurrences | 5,000 inspections, 10,000 findings, 64 MiB retained |
| `finding_reviews.json` | Analyst dispositions and learned fingerprints | Pruned to retained findings when reviews are saved |

Traffic is appended as one JSONL record per inspection. Concurrent writes are
grouped into batches of up to 32 inspections / 8 MiB, sharing one disk sync;
each caller waits for that sync before inspection succeeds. The dashboard
reads requests and findings from the same journal snapshot. Retention removes
whole inspections, keeping findings linked to their request. Periodic atomic
compaction bounds the journal to 80 MiB; an individual inspection exceeding
8 MiB of serialized evidence fails instead of being partially saved.

On first startup, legacy `findings.json` and `requests.json` are migrated into
the journal and removed after the replacement is synced. Back up the provider
store before upgrading; older binaries cannot read the new journal. Only one
gateway writer may own a provider store. An incomplete final journal append is
ignored by readers and truncated on restart; corrupt complete records stop
startup rather than silently losing history.

The writer admits at most 256 pending inspections / 16 MiB of encoded records,
including the in-flight batch. A full queue is an inspection failure, not a
successful write: enforce/redaction modes return `503`, while observe mode
retains its existing fail-open behavior. Shutdown drains accepted writes;
in-process cleanup refuses to run while writes are pending. Use the installer
cleanup command, which stops the gateway first.

Masked storage removes matched values and does not retain request previews.
Hash mode stores a SHA-256 identifier for matched values. `none` stores readable
evidence, including live credentials when they match, and should be used only
when that exposure is explicitly acceptable. Changing from `none` does not
rewrite historical records; clear existing findings separately if plaintext
must be removed.

When previews are enabled, the gateway stores a normalized view for display.
JSON is indented, JSON-compatible media types are recognized, JSON objects or
arrays encoded inside provider fields such as `text` and `arguments` are
expanded, and streamed SSE events expand each JSON `data:` payload. Forwarded
provider bytes are never reformatted. Inspection records include a schema
version, provider, model, direction, transaction ID, response-chain IDs,
content type, format, and explicit capture-truncation state so request and
response output can be compared across model APIs.
The dashboard groups these records by session and transaction, with each
request and response inspection displayed together.

### Maintenance And Data Removal

Use the following command to clear findings and requests while preserving
rules, analyst feedback, personal tokens and `.env`.

```bash
./install.sh --clean-findings
```

This stops the gateway while clearing traffic and restarts it only if it was
already running. Learned false-positive fingerprints remain; clearing traffic
does not reset policy or feedback. Do not run the binary's `-clean` command
against a store with an active writer.

Stop the stack while retaining the data volume and `.env`:

```bash
./install.sh --uninstall
```

The following command **permanently deletes the data volume**, including
rules, traffic, feedback and all personal tokens. Back up first.

```bash
docker compose down -v
```

Even `down -v` leaves the repository's `.env` and local client settings intact.
Clients using deleted personal tokens need replacements after redeployment.
Remove client integration separately with `./client.sh --uninstall claude`
or `./client.sh --uninstall codex` when needed.

## Dashboard

The dashboard uses a [role-based sidebar](#dashboard-roles-and-data-access)
with a light/dark theme toggle that respects the operating system default and
remembers an explicit choice per browser. It provides summary and donut
charts, signal-quality metrics, analyst finding dispositions, session and
transaction views, readable request previews, finding-to-request links, and
rule administration. Filters live in their own panel per list page, with a
"Clear filters" control and a search box, and are preserved through review
actions and detail-page navigation.

Each page request checks for store changes and reuses the cached snapshot
when possible. Refresh the page to see new activity.
Findings, session, and rule lists show up to 500 matching rows. Narrow the
filters to find older or more specific records. "Select all" applies only to
rows displayed in the current list.

Findings uses static cell highlights instead of animated row backgrounds and
hover filters to reduce repainting while scrolling or moving the pointer.
Evidence previews use ordinary block text capped at three lines instead of
WebKit line clamping, avoiding that browser-specific rendering path. Open a
finding to inspect its retained evidence; storage redaction and retention
limits still apply. Pages render without a JavaScript loading gate.

The verified false-positive rate uses only findings explicitly labeled
`confirmed` or `false positive`; confidence and fingerprint repetition remain
separate tuning indicators. A false-positive label teaches the gateway to
suppress future occurrences of that exact fingerprint for **every** rule
action, including `block` and `redact` — not just `log`. A confirmed label
overrides conflicting feedback for that fingerprint. Labeling does not hide
findings already recorded before the label was applied — it only suppresses
that exact fingerprint going forward.

Findings support both a per-row quick review (confirm/false-positive icon
buttons) and bulk review: select any number of rows and apply `confirmed`,
`false_positive`, or `unreviewed` to all of them at once, the same pattern
used for bulk rule actions.

Rule administration supports custom rule create/test/edit/delete, built-in
rule configuration, bulk actions, and audit entries. Startup adds newly shipped
built-ins and prunes built-ins removed from the release. Operator-configured
fields—including enabled state, action, pattern, severity, and description—are
preserved across restarts and rebuilds. Invalid or corrupt store files stop the
gateway instead of being silently overwritten.
The unchanged legacy built-in private-key pattern is upgraded to the full-PEM
detector; customized patterns and other operator settings remain intact.
Historical evidence is not rewritten during upgrades—clear it if earlier masked
findings may contain private-key material.

### Dashboard access and endpoints

Restrict the dashboard to intended users via a private network or
identity-aware proxy. Use port 9090 for
[sign-in and summary checks](#test-local-password-login). On gateway port
7080, the same `/api/summary` path can reach the default model provider.

| Dashboard path | Access |
|---|---|
| `/healthz`, `/favicon.ico`, `/login` | Public liveness, empty favicon response and local sign-in |
| `/login/github`, `/login/google` and their `/callback` paths | Public only when the corresponding provider is configured. A session requires an approved identity. |
| `GET /users` | Local admin only. Lists approved GitHub and Google accounts. |
| `GET /tokens`, `POST /tokens` | Interactive browser session. Everyone creates tokens for their own account. The local admin can view metadata and revoke tokens for all accounts. Changes require a CSRF token. |
| `GET /api/summary` | Personal totals for GitHub and Google sessions. Global totals for the local admin, including HTTP Basic. |
| `/`, `/findings`, `/requests`, `/sessions` and dashboard assets | Authenticated access. Other accounts' detail links return HTTP 404 for users. |
| `/rules` and its subpaths, finding review and bulk actions | Local admin only. All changes and sign-out require a POST with a valid CSRF token. |

### Activity Tracing

Open **Sessions**, select a session and choose **Trace**. The header identifies
the provider, model, gateway account and public token ID. Each step shows
the direction, role, timestamp and any findings for that content block.

[![Session trace for a support summary showing a prompt, ticket lookup, flagged tool result and assistant reply](images/session-trace.png)](images/session-trace.png)

In this example, the **Work laptop** token from the [Tokens page](#personal-tokens)
identifies the client. The email appears in the ticket lookup result at step 3.
Select `pii_email` to inspect the finding. This synthetic example uses a
`redact` rule and readable stored previews. Default masked storage omits
the preview text.

The gateway tags each scanned JSON value with its role in the conversation.
The trace shows whether a match came from tool arguments, a tool result or
assistant text. For example, you can distinguish a blocked command in a tool
call from the same command discussed in the preceding message. This works
across both OpenAI-style (`tool_calls`,
`function_call`) and Anthropic-style (`tool_use`, `tool_result`) message
shapes, including Responses API input/output and function-call items. Repeated
matches retain separate findings and activity paths. New inspections include
nanosecond timestamps and a per-store sequence for stable same-time ordering;
legacy timestamps alone cannot recover an otherwise unknown causal order.

Tracing is best-effort on two kinds of turns, which fall back to a flat,
per-request step instead of a structural breakdown: streamed (SSE) responses,
and masked, unsupported, or truncated previews. These cases do not drop
findings—they remain attached to the whole turn rather than one content block.

## Configuration

Use [`.env.example`](.env.example) as a reference and keep `.env` private.
The tables below give defaults for a fresh installation with `install.sh`
and Compose. The [native process settings](#native-process-settings) describe
how to run the binary directly.

[Routing and authentication](#routing-and-authentication) · [Network](#network-and-public-urls) · [Dashboard](#dashboard-accounts) · [Policy](#inspection-policy) · [Limits](#limits-and-timeouts) · [Metrics](#metrics-delivery) · [Build](#build-metadata)

For settings managed by the installer, command-line flags take precedence
over nonempty environment variables, then saved values, then defaults.
The installer writes the resolved settings back to `.env`, preserves
additional entries such as OAuth settings and never executes the file as
shell code. Check for exported variables before deploying. Compose also
uses shell values ahead of `.env`.

| Change | Apply from the repository root |
|---|---|
| Routes or upgrade to personal tokens | `./install.sh all` rebuilds both services and regenerates the store mapping |
| Gateway authentication, policy, limits or metrics | `./install.sh gateway` |
| Dashboard credentials, OAuth or cookie settings | `./install.sh dashboard` ends current browser sessions and applies the allowlists |
| Issue or revoke a personal token | Use **Tokens** in the dashboard. No restart is needed. |

Run `./install.sh --help` for flags. For deployments managed directly with
Compose, see [rebuilding without rewriting the file](#rebuild-source-changes-without-modifying-env).

### Routing and authentication

| Variable | Default | Description |
|---|---|---|
| `LUMINATE_PROVIDER_ROUTES` | required | Comma-separated `name=url` pairs. Repeat `--route` to set [multiple providers](#routing). |
| `LUMINATE_DEFAULT_PROVIDER` | empty | Configured route for unrecognized prefixes, set with `--default-provider` |
| `LUMINATE_UNAUTHENTICATED_PROVIDERS` | empty | Comma-separated route names that allow requests without a gateway header. Repeat `--no-auth-provider` or `--unauth-provider`. |
| `LUMINATE_AUTH_TOKEN` | generated unless personal tokens are required | Shared credential on the server. A client can supply its own personal token or the shared token. |
| `LUMINATE_REQUIRE_USER_TOKEN` | `false` | Set to `true` to [require personal tokens](#require-personal-tokens-for-all-model-traffic) on all model routes, including the default and exempt routes. |

### Network and public URLs

The bind hosts and ports control where Compose publishes each service.
The installer builds public URLs from the scheme, public host and ports
only when the corresponding URL is empty. If an address changes, update
the saved URLs with `--public-url` and `--dashboard-url` as needed.

| Variable | Default | Description |
|---|---|---|
| `LUMINATE_BIND_HOST` | `127.0.0.1` | Published gateway host interface |
| `LUMINATE_UI_BIND_HOST` | `127.0.0.1` | Separate dashboard interface. Set this in `.env` for private network access. |
| `LUMINATE_PUBLIC_HOST` | `127.0.0.1` | Hostname printed in generated client URLs |
| `LUMINATE_PUBLIC_SCHEME` | `http` | Scheme printed in generated client URLs |
| `LUMINATE_PORT` | `7080` | Published gateway port |
| `LUMINATE_UI_PORT` | `9090` | Published dashboard port |
| `LUMINATE_PUBLIC_URL` | generated | Exact public gateway URL used by client helpers |
| `LUMINATE_DASHBOARD_PUBLIC_URL` | generated | Browser origin used to construct OAuth callbacks and infer cookie security |

### Dashboard accounts

Keep the local admin credentials configured with or without OAuth.
For each provider, configure both client fields and verify the
[callback and account IDs](#optional-github-and-google-sign-in).

| Variable | Default | Description |
|---|---|---|
| `LUMINATE_UI_STORES` | generated | Comma-separated `provider=directory` pairs such as `openai=/data/luminate/openai`. Set explicitly when running Compose without the installer. |
| `LUMINATE_UI_USERNAME` | `admin` | Sole local administrator. The installer accepts letters, digits, dots, underscores and hyphens. |
| `LUMINATE_UI_PASSWORD` | generated | Required local password. Keep it separate from gateway tokens. |
| `LUMINATE_UI_COOKIE_SECURE` | inferred from public URL | Leave blank for automatic selection. OAuth requires Secure cookies for HTTPS and non-Secure cookies for loopback HTTP. |
| `LUMINATE_UI_GITHUB_CLIENT_ID` | empty | GitHub OAuth App client ID |
| `LUMINATE_UI_GITHUB_CLIENT_SECRET` | empty | GitHub OAuth App client secret |
| `LUMINATE_UI_GITHUB_ALLOWED_IDS` | empty | Comma-separated numeric GitHub user IDs. Empty denies all GitHub accounts. |
| `LUMINATE_UI_GOOGLE_CLIENT_ID` | empty | Google web application client ID |
| `LUMINATE_UI_GOOGLE_CLIENT_SECRET` | empty | Google web application client secret |
| `LUMINATE_UI_GOOGLE_ALLOWED_IDS` | empty | Comma-separated, case-sensitive Google subject IDs. Empty denies all Google accounts. |

### Inspection policy

| Variable | Default | Description |
|---|---|---|
| `LUMINATE_MODE` | `enforce` | `enforce` rejects block matches with HTTP 403. `observe` records what would have been blocked. |
| `LUMINATE_REDACT_STORAGE` | `mask` | Mask evidence, store a `hash`, or use `none` to retain readable evidence and previews. |
| `LUMINATE_REDACT_TRAFFIC` | `none` | Use `rule` for explicit redact actions or `all` for all retained matches in forwarded traffic. |
| `LUMINATE_STREAM_MODE` | `buffer` | `buffer` or `tee`. Enforcement and traffic redaction force buffering. |
| `LUMINATE_RULE_PROFILE` | `prod` | `prod`, `dev`, `balanced` or `strict` tune [built-in detection](#detection-coverage). The native binary defaults to `balanced`. |

### Limits and timeouts

Use positive values for all numeric limits. The gateway rate limit applies
per client IP across tokens and returns HTTP 429 when the bucket is empty.
Dashboard sign-in has a [separate limit](#test-local-password-login).

| Variable | Default | Description |
|---|---|---|
| `LUMINATE_MAX_BODY` | `10485760` | Maximum bytes per request or buffered response (10 MiB) |
| `LUMINATE_MAX_RESP_INSPECT` | `1048576` | Maximum bytes captured for inspection per tee stream (1 MiB) |
| `LUMINATE_UPSTREAM_TIMEOUT` | `120` | Seconds to wait for upstream response headers. Streaming may continue beyond this interval. |
| `LUMINATE_READ_TIMEOUT` | `120` | Seconds allowed to read the inbound gateway request, including the body |
| `LUMINATE_RATE_RPS` | `50` | Requests per second replenished per client IP |
| `LUMINATE_RATE_BURST` | `100` | Maximum accumulated request allowance per client IP |
| `LUMINATE_TRUSTED_PROXIES` | empty | Comma-separated proxy CIDRs trusted for `X-Forwarded-For` |

### Metrics delivery

| Variable | Default | Description |
|---|---|---|
| `LUMINATE_METRICS_URL` | empty | Optional HTTPS or local/private HTTP event destination |
| `LUMINATE_METRICS_API_KEY` | empty | Bearer token or Datadog API key for event delivery |
| `LUMINATE_METRICS_FORMAT` | `json` | Event payload format of `json` or `datadog` |
| `LUMINATE_METRICS_SERVICE` | `luminate` | Service name attached to emitted events |

An empty URL disables forwarding. External metrics URLs require HTTPS. Local and
private destinations may use HTTP. Configure the final destination URL directly.
The emitter rejects redirects to keep events and API keys at that endpoint.

Metrics delivery is asynchronous and non-blocking. The gateway emits finding,
request, blocked, redacted, and heartbeat events; a full queue or unavailable
destination can cause events to be dropped rather than delaying model traffic.

### Native process settings

The [native binary](#local-build-and-run) reads exported variables. Compose
sets the transport, listener and database path inside each container and
expects TLS termination at a reverse proxy.

| Variable | Native default | Description |
|---|---|---|
| `LUMINATE_TRANSPORT` | `proxy` | Run the gateway with `proxy` or the dashboard with `ui`. |
| `LUMINATE_DB` | `~/.luminate-oss` | Shared [storage root](#storage) for the token registry and provider directories. Compose uses `/data/luminate`. |
| `LUMINATE_ADDR` | `127.0.0.1:7080` | Gateway listen address |
| `LUMINATE_UI_ADDR` | `127.0.0.1:9090` | Dashboard listen address |
| `LUMINATE_TLS_CERT` | empty | Gateway TLS certificate file. Set both TLS paths together. |
| `LUMINATE_TLS_KEY` | empty | Gateway TLS private key file |

With no shared token and `LUMINATE_REQUIRE_USER_TOKEN=false`, the native
gateway accepts anonymous requests on loopback and refuses to bind to a
non-loopback address. Set a shared token or require personal tokens before
publishing the gateway. The Compose gateway listens on all interfaces
inside its container, even when the host port is bound to loopback.

### Build metadata

Compose passes these values to the image build. Rebuild the image after
changing them and run `docker compose run --rm gateway -version` to verify.

| Variable | Default | Description |
|---|---|---|
| `LUMINATE_VERSION` | `dev` | Binary version |
| `LUMINATE_COMMIT` | `unknown` | Source revision |

## Production Notes

Before exposing the gateway or dashboard to a network, complete these steps.

1. Put both services behind TLS.
2. Expose the gateway to clients and restrict the dashboard to an admin network
   or identity-aware proxy.
3. Keep `.env` mode `0600`, rotate generated credentials, and keep upstream API
   credentials in clients or a secret manager.
4. Keep `LUMINATE_UNAUTHENTICATED_PROVIDERS` empty unless a separate trusted
   network control protects those routes.
5. Set `LUMINATE_TRUSTED_PROXIES` only to exact reverse-proxy CIDRs.
6. Back up the Docker volume and monitor health, `503` responses, disk space,
   container restarts, and metrics delivery.
7. Test custom rules and enforcement against representative traffic before
   enabling blocking.

Compose runs containers as a non-root distroless user with a read-only root
filesystem, dropped Linux capabilities, `no-new-privileges`, bounded PIDs, and
bounded Docker logs.

Operational limits:

- The journal and JSON policy files are designed for one gateway writer per
  provider store and one dashboard, not shared-volume multi-writer replicas.
- `CONNECT`, protocol upgrades, and encoded request bodies are rejected because
  they would bypass body inspection.
- Tee mode inspects at most `LUMINATE_MAX_RESP_INSPECT` bytes of a streamed
  response after delivery. Truncated captures are marked in stored metadata.
  Use buffered enforcement when complete pre-delivery inspection is required.
- `/healthz` is a liveness endpoint. It does not test upstream availability.
- Regex and contextual detection is a policy aid, not a guarantee that every
  sensitive value or attack will be identified.

## Detection performance

At startup, each provider compiles the active policy. A single pass over the
payload indexes short sequences of characters. A rule can be skipped only
when a required condition is absent. All remaining candidates run against
the original inspection text using Go regexp. Unchanged rules reuse their
compiled patterns after dashboard edits.

The gateway checks policy file identity and metadata on every inspection.
Use atomic file replacement for manual edits, as the dashboard does.
Each provider admits up to twice the startup `GOMAXPROCS` in concurrent
inspections. Waiting clients can cancel and upstream model calls do not
hold inspection slots. Audit writes start immediately and share a disk sync
when multiple records are waiting.

See [PERFORMANCE.md](PERFORMANCE.md) for benchmarks, limitations and tuning.

## Development

Run all checks:

```bash
test -z "$(gofmt -l .)"
go test -race ./...
go test ./internal/proxy -run '^$' -fuzz=FuzzInspectionView -fuzztime=10s -parallel=2
go test ./internal/engine -run '^$' -fuzz=FuzzPrefilter -fuzztime=10s -parallel=2
go vet ./...
go run golang.org/x/vuln/cmd/govulncheck@v1.9.0 ./...
go run honnef.co/go/tools/cmd/staticcheck@v0.7.0 ./...
bash -n install.sh
bash -n client.sh
LUMINATE_AUTH_TOKEN=test-token \
LUMINATE_PROVIDER_ROUTES=openai=https://api.openai.com \
LUMINATE_UI_STORES=openai=/data/luminate/openai \
LUMINATE_UI_USERNAME=admin \
LUMINATE_UI_PASSWORD=test-password \
docker compose --env-file /dev/null config --quiet
```

The development checks download Staticcheck and govulncheck via `go run`.
The application uses only the Go standard library. Compose validation uses
placeholder values and leaves your `.env` untouched. These checks run without
starting containers or clearing traffic.

The Go suite includes isolated installer/client behavior tests using temporary
fixtures and stubbed Docker/health-check commands; it does not deploy services
or change local client settings. Dashboard tests also verify that the saved-theme
script matches its Content Security Policy hash and that JavaScript URLs track
the embedded content version.

### Repository Layout

| Path | Purpose |
|---|---|
| `main.go` | Gateway/dashboard startup, health checks, and traffic maintenance |
| `internal/proxy/` | Routing, HTTP protections, inspection views, and streaming |
| `internal/engine/` | Matching, validation, confidence, redaction, and admission limits |
| `internal/store/` | JSON policy, cached feedback, traffic journal, and batched writer |
| `internal/dashboard/` | Login, identity providers, sessions, handlers, snapshots, views, persistence and activity traces |
| `internal/dashboard/templates/`, `internal/dashboard/assets/` | Embedded dashboard HTML/CSS and JavaScript |
| `internal/rules/`, `internal/metrics/` | Built-in detectors and optional event delivery |
| `samples/`, `tests/` | Detection fixtures, including the all-rules coverage corpus |
| `PERFORMANCE.md` | Reproducible swarm benchmarks, measured results, and limits |

Sample payloads are synthetic detector inputs. Never execute their contents.
The tests generate credential-shaped examples in memory from public labels.
For manual inspection, render a sample to standard output from the repo root.

```bash
go run ./cmd/render-sample samples/all-rules-trigger-payload.txt
go run ./cmd/render-sample tests/rule_secret.txt
```

Keep rendered output out of Git. To scan the working tree with the default
Gitleaks rules, run `gitleaks dir --redact .`.

Local settings, `.env`, and profiling output are excluded from Git or the
Docker build context as appropriate. Avoid `git clean -fdx` for housekeeping:
it can delete ignored credentials and untracked implementation/test files.

### Local Build And Run

Build and inspect version metadata:

```bash
go build -o luminate .
./luminate -version
```

The native binary reads exported environment variables. It does not load
`.env` automatically. Start the gateway in a Bash terminal and enter the
private token your clients will use.

```bash
read -rs -p 'Gateway token: ' LUMINATE_AUTH_TOKEN
printf '\n'
LUMINATE_PROVIDER_ROUTES=openai=https://api.openai.com \
LUMINATE_AUTH_TOKEN="${LUMINATE_AUTH_TOKEN:?A nonempty token is required for this example}" \
LUMINATE_DB="$HOME/.luminate-oss" \
./luminate
unset LUMINATE_AUTH_TOKEN
```

In another Bash terminal, use the same provider store for the dashboard.
Export the optional OAuth variables and public URL in that terminal before
starting the dashboard if you want external sign-in.

```bash
read -rs -p 'Dashboard password: ' LUMINATE_UI_PASSWORD
printf '\n'
LUMINATE_TRANSPORT=ui \
LUMINATE_DB="$HOME/.luminate-oss" \
LUMINATE_UI_USERNAME=admin \
LUMINATE_UI_PASSWORD="$LUMINATE_UI_PASSWORD" \
LUMINATE_UI_STORES="openai=$HOME/.luminate-oss/openai" \
./luminate
unset LUMINATE_UI_PASSWORD
```

Native defaults are `LUMINATE_TRANSPORT=proxy` and
`LUMINATE_ADDR=127.0.0.1:7080`. The `ui` transport uses
`LUMINATE_UI_ADDR=127.0.0.1:9090`. To serve TLS directly on the native
gateway, set both `LUMINATE_TLS_CERT` and `LUMINATE_TLS_KEY` to file paths.
The supplied Compose stack sets the internal addresses and transport for
each service and expects TLS termination at a reverse proxy.

## License

Luminate is licensed under the GNU General Public License v3.0 only. See
[LICENSE](LICENSE).
