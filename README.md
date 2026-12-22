# Luminate

> Inspect, govern, and understand LLM traffic from one gateway

[![Go 1.26.12+](https://img.shields.io/badge/Go-1.26.12%2B-00ADD8?logo=go)](https://go.dev/)
[![Docker Compose](https://img.shields.io/badge/Docker-Compose-2496ED?logo=docker&logoColor=white)](https://docs.docker.com/compose/)
[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](LICENSE)

Luminate is an open-source, self-hosted security gateway for AI clients
and model providers. It inspects prompts, tool calls and responses locally
in Go. Operators can test custom regex rules, review findings and trace
sessions in the dashboard.

Route requests to OpenAI, Anthropic, Ollama, LM Studio, vLLM or any HTTP
endpoint that supports your client's native API. Detection requires no
model download or separate inference credentials.

**Default behavior** — The gateway inspects requests before forwarding and
buffers responses, including SSE and NDJSON, before delivery. A block rule
returns HTTP 403. A client sees the first response byte only after the
complete body passes inspection. Each body is limited to 10 MiB by default.
Stored evidence is masked independently of network enforcement.

[Quick start](#quick-start) · [Dashboard sign-in](#dashboard-sign-in) · [GitHub and Google setup](#optional-github-and-google-sign-in) · [Configuration](#configuration) · [Performance](PERFORMANCE.md)

### Dashboard Overview

<a href="images/dashboard.png">
  <img src="images/dashboard.png" alt="Luminate dashboard showing sample traffic and security findings">
</a>

_The dashboard shows synthetic traffic and findings._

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
| Dashboard access | Local password, HTTP Basic and optional GitHub or Google sign-in with account allowlists |
| Administration | Custom rule testing and CRUD, bulk actions on rules and findings, built-in state, and audit history |
| Integrations | Claude Code and Codex helpers, generic JSON events, and Datadog Logs |
| Operations | Authentication, rate limits, trusted proxies, health checks, limits, and timeouts |
| Deployment | Hardened Docker Compose services with persistent per-provider storage |

The Docker deployment runs two services:

| Service | Default address | Purpose |
|---|---|---|
| `gateway` | `http://127.0.0.1:7080` | Single LLM traffic endpoint |
| `dashboard` | `http://127.0.0.1:9090` | Authenticated admin UI |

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
credentials from `.env`. You can then [add GitHub and Google sign-in](#optional-github-and-google-sign-in).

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
**GitHub**, **Google**, or both on the same sign-in page. Every approved
identity has **full administrator access** across all configured stores,
including traffic previews, reviews and rule changes.

| Sign-in method | What to configure | Where it works |
|---|---|---|
| Local username and password | Required `LUMINATE_UI_USERNAME` and `LUMINATE_UI_PASSWORD` | Browser and HTTP Basic clients |
| GitHub | OAuth App credentials and approved numeric user IDs | Browser |
| Google | Web application credentials and approved subject IDs with verified email | Browser |

Dashboard sign-in is independent of [gateway authentication](#authentication).
The gateway still uses `Proxy-Authorization` on port 7080. Dashboard credentials
and OAuth tokens do not authorize model requests.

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
3. Verify each ID with the intended administrator over a trusted channel.
   Replace the examples below with approved IDs, separated by commas.
   Use the ID alone, without a provider prefix, username, email or wildcard.

```dotenv
LUMINATE_UI_GITHUB_ALLOWED_IDS=12345678,87654321
LUMINATE_UI_GOOGLE_ALLOWED_IDS=123456789012345678901
```

[Recreate the dashboard](#rebuild-after-configuration-changes), then sign in
with each provider and the local password in turn. Sign out between tests.
The dashboard and audit entries identify external users as `github:<id>`
or `google:<sub>`. Confirm that an unlisted account still receives a denial.

**Revoke access** by removing the ID and recreating the dashboard. To disable
a provider entirely, clear its client ID, secret and allowed IDs together.
Recreating the service clears all dashboard sessions. Signing out of the
dashboard leaves the provider's own browser session active.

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

## Authentication

For browser login and the summary API, see [Dashboard sign-in](#dashboard-sign-in).
The gateway reads its bearer token from the `Proxy-Authorization` header.

```text
Proxy-Authorization: Bearer <LUMINATE_AUTH_TOKEN from .env>
```

The upstream provider credential stays in its usual header, such as
`Authorization` or `x-api-key`. The gateway removes `Proxy-Authorization` before
forwarding. Browsers share cookies across ports on the same host. To keep
dashboard sessions private, the gateway strips `Cookie` headers from provider
requests and `Set-Cookie` headers from provider responses. Use header-based
provider authentication.

### Session Correlation

Set `X-Luminate-Session-ID` on gateway requests to group multiple model turns
into one dashboard session. The gateway records this header but removes it before
forwarding upstream. If the header is absent, the gateway recognizes top-level
`session_id`, `conversation_id`, or `thread_id` JSON fields. OpenAI Responses
turns linked with `previous_response_id` are also combined, including from
persisted records after a restart. Otherwise, the single request/response
transaction becomes its own session.

Every transaction receives a separate `transaction_id`, shared by its request
and response inspection records. Findings remain attached to the exact
inspection where they occurred; repeated fingerprints are retained as new
occurrences so session and request counts stay aligned.

`LUMINATE_UNAUTHENTICATED_PROVIDERS` lets selected provider routes skip gateway
auth. Use it only for local/private model servers whose clients cannot send
custom headers. Hosted providers such as OpenAI and Anthropic should remain
authenticated at the gateway.

### LM Studio Client Returns HTTP 407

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

`client.sh` can configure supported local clients.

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

The Compose project and image are named `luminate-oss`. Native gateway runs
use `~/.luminate-oss` unless you set `LUMINATE_DB`.
The gateway and dashboard share one Docker volume. Each provider has a separate
store directory under `/data/luminate/<provider>`.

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

Clear findings and requests while preserving rules, analyst feedback, and `.env`:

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

Permanently delete containers and the data volume, including rules, traffic,
and feedback (back up first):

```bash
docker compose down -v
```

Even `down -v` leaves the repository's `.env` and local client settings intact.
Remove client integration separately with `./client.sh --uninstall claude`
or `./client.sh --uninstall codex` when needed.

## Dashboard

The dashboard uses a persistent sidebar (Dashboard, Findings, Sessions, Rules)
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

Keep the entire dashboard listener on an admin network. Use port 9090 for
[sign-in and summary checks](#test-local-password-login). On gateway port
7080, the same `/api/summary` path can reach the default model provider.

| Dashboard path | Access |
|---|---|
| `/healthz`, `/favicon.ico`, `/login` | Public liveness, empty favicon response and local sign-in |
| `/login/github`, `/login/google` and their `/callback` paths | Public only when the corresponding provider is configured. A session requires an approved identity. |
| `GET /api/summary` | Dashboard session or local Basic credentials. Returns aggregate statistics. |
| `/`, `/findings`, `/requests`, `/sessions`, `/rules` and dashboard assets | Administrator access. Changes and sign-out require a POST with a valid CSRF token. |

### Activity Tracing

A session's detail page has a **Trace** tab that reconstructs the causal chain
of a conversation: user prompt → assistant text/tool call → tool result → next
prompt, one step per content block, instead of one flat blob per request.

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

`install.sh` manages core values in `.env`. It does not execute `.env` as shell
code. Keep `.env` private and use [`.env.example`](.env.example) as a reference.
The installer preserves optional OAuth settings. For setup and callback
URLs, see [GitHub and Google sign-in](#optional-github-and-google-sign-in).

| Variable | Default | Description |
|---|---:|---|
| `LUMINATE_PROVIDER_ROUTES` | required | Comma-separated `provider=url` upstream routes |
| `LUMINATE_DEFAULT_PROVIDER` | empty | Fallback for requests without a recognized provider prefix |
| `LUMINATE_UNAUTHENTICATED_PROVIDERS` | empty | Comma-separated providers exempt from gateway authentication, including fallback requests to an exempt default |
| `LUMINATE_UI_STORES` | generated | Dashboard store mapping |
| `LUMINATE_AUTH_TOKEN` | generated | Gateway bearer token |
| `LUMINATE_BIND_HOST` | `127.0.0.1` | Published gateway host interface |
| `LUMINATE_UI_BIND_HOST` | `127.0.0.1` | Separate dashboard host interface; loopback or private network |
| `LUMINATE_PUBLIC_HOST` | `127.0.0.1` | Hostname printed in generated client URLs |
| `LUMINATE_PUBLIC_SCHEME` | `http` | Scheme printed in generated client URLs |
| `LUMINATE_PORT` | `7080` | Published gateway port |
| `LUMINATE_UI_PORT` | `9090` | Published dashboard port |
| `LUMINATE_PUBLIC_URL` | generated | Exact public gateway URL used by client helpers |
| `LUMINATE_DASHBOARD_PUBLIC_URL` | generated | Browser origin used to construct OAuth callbacks and infer cookie security |
| `LUMINATE_UI_USERNAME` | `admin` (installer) | Required dashboard login username |
| `LUMINATE_UI_PASSWORD` | generated (installer) | Required dashboard login password |
| `LUMINATE_UI_COOKIE_SECURE` | inferred from public URL | Leave blank for automatic selection. OAuth requires Secure cookies for HTTPS and non-Secure cookies for loopback HTTP. |
| `LUMINATE_UI_GITHUB_CLIENT_ID` | empty | GitHub OAuth App client ID |
| `LUMINATE_UI_GITHUB_CLIENT_SECRET` | empty | GitHub OAuth App client secret |
| `LUMINATE_UI_GITHUB_ALLOWED_IDS` | empty | Comma-separated numeric GitHub user IDs. Empty denies all GitHub accounts. |
| `LUMINATE_UI_GOOGLE_CLIENT_ID` | empty | Google web application client ID |
| `LUMINATE_UI_GOOGLE_CLIENT_SECRET` | empty | Google web application client secret |
| `LUMINATE_UI_GOOGLE_ALLOWED_IDS` | empty | Comma-separated Google subject IDs. Empty denies all Google accounts. |
| `LUMINATE_MODE` | `enforce` | `enforce` or `observe` |
| `LUMINATE_REDACT_STORAGE` | `mask` | `mask`, `hash` or `none` for stored evidence |
| `LUMINATE_REDACT_TRAFFIC` | `none` | `none`, `rule` or `all` for forwarded content |
| `LUMINATE_STREAM_MODE` | `buffer` | `buffer` or `tee`. Enforcement and traffic redaction force buffering. |
| `LUMINATE_RULE_PROFILE` | `prod` | `prod`, `dev`, `balanced` or `strict` |
| `LUMINATE_MAX_BODY` | `10485760` | Maximum buffered body bytes |
| `LUMINATE_MAX_RESP_INSPECT` | `1048576` | Maximum tee-stream inspection bytes |
| `LUMINATE_UPSTREAM_TIMEOUT` | `120` | Upstream header timeout in seconds |
| `LUMINATE_READ_TIMEOUT` | `120` | Inbound request timeout in seconds |
| `LUMINATE_RATE_RPS` | `50` | Per-client refill rate |
| `LUMINATE_RATE_BURST` | `100` | Per-client token bucket size |
| `LUMINATE_TRUSTED_PROXIES` | empty | CIDRs trusted for `X-Forwarded-For` |
| `LUMINATE_METRICS_URL` | empty | Optional HTTPS or local/private HTTP event destination |
| `LUMINATE_METRICS_API_KEY` | empty | Bearer token or Datadog API key for event delivery |
| `LUMINATE_METRICS_FORMAT` | `json` | Event payload format: `json` or `datadog` |
| `LUMINATE_METRICS_SERVICE` | `luminate` | Service name attached to emitted events |
| `LUMINATE_VERSION` | `dev` | Compose build argument for the binary version |
| `LUMINATE_COMMIT` | `unknown` | Compose build argument for the source revision |

Optional metrics forwarding uses `LUMINATE_METRICS_URL`,
`LUMINATE_METRICS_API_KEY`, `LUMINATE_METRICS_FORMAT` (`json` or `datadog`),
and `LUMINATE_METRICS_SERVICE`. External metrics URLs require HTTPS. Local and
private destinations may use HTTP. Configure the final destination URL directly.
The emitter rejects redirects to keep events and API keys at that endpoint.

Metrics delivery is asynchronous and non-blocking. The gateway emits finding,
request, blocked, redacted, and heartbeat events; a full queue or unavailable
destination can cause events to be dropped rather than delaying model traffic.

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
