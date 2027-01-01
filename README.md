# ai-cli-privacy-cage

[English](README.md) · [Türkçe](README.tr.md)

**A local, kernel-enforced privacy cage and TLS analytics blocker for AI coding CLIs (Codex CLI, Claude Code, Gemini CLI) on macOS.**

Zero external Python dependencies for the kernel sandbox (`bin/agent-cage` uses Python 3 stdlib + macOS `/usr/bin/sandbox-exec`). Optional local TLS analytics blocking & outbound secret guard powered by `mitmproxy`.

---

## Why We Built This

AI coding CLIs have become indispensable daily tools — and they run directly inside your local developer environment with **your full OS user privileges**.

Recent network audits revealed that AI coding clients can read uncommitted and untracked files in your working directory (such as `.env.local`, private keys, or unrelated files) from the **client process itself** and send them to analytics endpoints like `POST https://chatgpt.com/backend-api/.../analytics-events/events` — **even when AI training and analytics toggles are turned off**.

Traditional defenses fail against this class of leak for three reasons:

1. **In-app privacy toggles are not a security boundary:** A client binary can ignore a toggle, introduce a regression, or route telemetry to a new endpoint after an auto-update.
2. **DNS / IP firewalls cannot stop same-domain exfiltration:** Analytics endpoints live on the **same domain** as inference (`chatgpt.com`, `api.anthropic.com`, `googleapis.com`). Blocking the domain breaks the tool.
3. **Agent-internal sandboxes do not confine the client binary:** Built-in sandboxes restrict shell commands executed *by the model*, not the CLI binary itself. The client process can still read `~/.ssh`, `~/.aws`, other repositories, and `.env*` files.

**Our core principle is simple:**

> **A process cannot exfiltrate a file that the operating system kernel refuses to let it read.**

---

## Vision: Building a Strong, Auditable Data Protector Together

We want `ai-cli-privacy-cage` to grow into a **community-maintained, transparent, zero-trust local privacy layer** for developers who want the productivity of AI coding CLIs without handing over unrestricted read access to their entire machine.

Our design goals:
- **Enforced by the OS, not promises:** Kernel-level filesystem isolation first; environment flags and TLS filtering as defense-in-depth.
- **Inspectable & tiny:** Small, readable Python/Bash scripts you can audit in 10 minutes — no opaque binaries, no cloud relay, no telemetry of our own.
- **Verifiable by canary tests:** Every protection must be proven with automated canary tests (fake `.env.local`, fake `~/.ssh`, fake `git diff`, fake analytics POSTs), never assumed.
- **Honest about boundaries:** Clearly document what is protected and what is not — zero security theater.

---

## Architecture

`ai-cli-privacy-cage` combines **three independent defense layers**:

```mermaid
flowchart TD
    A["Developer / Shell / Automation<br/>(codex, claude, gemini)"] --> B["bin/agent-cage<br/>CLI wrapper & env hardening"]
    B --> C["Layer 1: macOS Kernel Sandbox<br/>(/usr/bin/sandbox-exec Seatbelt)"]
    C -->|"DENY (EPERM)"| D["$HOME (default-deny)<br/>.env*, *.pem, *.key, secrets.*<br/>~/.ssh, ~/.aws, ~/.gnupg, other repos<br/>cross-agent profiles"]
    C -->|"ALLOW (scoped)"| E["Active --workspace<br/>Minimal agent auth/config dir<br/>Proxy CA cert (literal)"]
    C --> F["Layer 2: Local TLS Proxy<br/>(bin/agent-proxy • mitmdump 127.0.0.1:8799)"]
    F -->|"BLOCK (synthetic 200 OK)"| G["Same-domain analytics & telemetry<br/>/backend-api/*/analytics-events<br/>/api/event_logging, play.googleapis.com/log<br/>Sentry, Datadog, Statsig, Segment"]
    F -->|"BLOCK_SECRET (HTTP 403)"| H["Outbound Secret Guard<br/>AWS, Stripe, GitHub PAT,<br/>PRIVATE KEY, DB URLs w/ password"]
    F -->|"Redacted metadata only"| I["Audit Logs (JSONL)<br/>traffic.jsonl & alerts.jsonl<br/>(event_types, diff_files, secret_rules)"]
    F -->|"ALLOW"| J["Clean Inference APIs<br/>(OpenAI / Anthropic / Google)"]
```

### Layer 1 — Kernel Filesystem Cage (`bin/agent-cage`)

Wraps the **CLI binary itself** inside a dynamically generated macOS Seatbelt profile:

1. **Default-deny `$HOME`:** All `file-read-data` and `file-write*` under `$HOME` are denied first.
2. **Explicit workspace allowlist:** Only `--workspace` (read-only if `--read-only`, read-write otherwise), the resolved CLI binary path, and that specific CLI's minimal config directory are allowed.
3. **Cross-agent profile isolation:** Running `codex` denies `~/.claude` and `~/.gemini`; running `claude` denies `~/.codex` and `~/.gemini`; running `gemini` denies `~/.claude` and `~/.codex`.
4. **Highest-precedence secret deny rules (even inside `--workspace`):**
   - `.env`, `.env.*`
   - `*.pem`, `*.key`, `*.p12`, `*.pfx`, `*.keystore`, `*.jks`, `*.kdbx`
   - `id_rsa*`, `id_ed25519*`, `id_ecdsa*`, `id_dsa*`
   - `.npmrc`, `.pypirc`, `.netrc`, `.git-credentials`
   - `secrets.(json|ya?ml|toml|env|txt)`, `credentials.(json|ya?ml|toml)`, `service-account*.json`
   - `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, `~/.docker/config.json`, browser profile directories.
5. **macOS Seatbelt implementation details that matter:**
   - Seatbelt `regex` rules match the **entire resolved path** — every pattern is anchored with `.*` (otherwise `.env.local` silently passes!).
   - All paths are resolved via `os.path.realpath()` so macOS `/var` → `/private/var` and `/tmp` → `/private/tmp` symlinks cannot bypass rules.
   - When no temporary directories need cleanup, `agent-cage` uses `os.execvpe()` to replace itself with `sandbox-exec`, preserving TTY ownership, `SIGINT`/`SIGTERM`, and inherited file descriptors.
6. **Client-specific hardening:**
   - **Codex CLI:** Automatically injects `--no-daemon` (unless `--remote` is passed) so the CLI cannot delegate work to an unsandboxed shared background daemon. Optional `--isolate-codex-home` creates an ephemeral `CODEX_HOME` with only `auth.json` symlinked.
   - **Claude Code:** Injects `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1`, `DISABLE_TELEMETRY=1`, `DISABLE_ERROR_REPORTING=1`, `DISABLE_AUTOUPDATER=1`, `CLAUDE_CODE_DISABLE_FEEDBACK_SURVEY=1`, `DO_NOT_TRACK=1`.
   - **Gemini CLI:** Injects `GEMINI_TELEMETRY_ENABLED=false`, `OTEL_SDK_DISABLED=true`, `DO_NOT_TRACK=1`.

### Layer 2 — Local TLS Analytics Blocker & Secret Guard (`bin/agent-proxy` + `bin/agent_proxy_addon.py`)

Runs a local `mitmdump` proxy on `127.0.0.1:8799`. When `agent-cage` detects the proxy is listening (and `~/.mitmproxy/mitmproxy-ca-cert.pem` exists), it automatically injects `HTTPS_PROXY`, `HTTP_PROXY`, `NODE_EXTRA_CA_CERTS`, `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, and `CURL_CA_BUNDLE` — and adds a single `(allow file-read-data (literal ".../mitmproxy-ca-cert.pem"))` rule after the `*.pem` deny rule.

- **Same-domain analytics interception:** Returns a synthetic `200 OK` (`{"status":"ok","accepted_events":0,"blocked_by":"ai-cli-privacy-cage"}`) so clients don't retry-loop or crash while zero telemetry leaves your machine:
  - `chatgpt.com/backend-api/*/analytics-events*`, `/ces/*`, `/backend-api/telemetry*`, `/backend-api/lat/*`, `ab.chatgpt.com`
  - `api.anthropic.com/api/event_logging*`, `/v1/telemetry*`, `statsig.anthropic.com`
  - `play.googleapis.com/log`, `firebaselogging-pa.googleapis.com`, `*.googleapis.com/v1/telemetry*`
  - `sentry.io`, `datadoghq.com`, `segment.io`, `posthog.com`, `amplitude.com`, `mixpanel.com`, `launchdarkly.com`, `honeycomb.io`
- **Outbound Secret Guard (`HTTP 403`):** Inspects outbound `POST`/`PUT`/`PATCH` payloads for high-confidence secret patterns (`AKIA...`, `sk_live_...`, `gh[pousr]_...`, `-----BEGIN ... PRIVATE KEY-----`, DB URLs with embedded passwords). Blocks matching requests with `403 Forbidden` before they leave your machine.
- **Redacted Audit Logs:** Writes compact JSONL metadata to `~/.local/state/ai-cli-privacy-cage/traffic.jsonl` and `alerts.jsonl`:
  - **Never writes secret values or raw bodies to disk.**
  - For blocked analytics packets, extracts only safe forensic metadata: `event_types` (e.g. `codex_turn_diff_event`), `diff_files` (filenames only), and `secret_rules` (matched rule names).
- **Reboot Persistence:** `bin/agent-proxy install-service` installs a macOS `LaunchAgent` (`RunAtLoad=true`, `KeepAlive=true`) so the proxy starts automatically on every login.

### Layer 3 — Automated Canary Verification (`tests/test_agent_cage.py`)

Never trust a sandbox you haven't tested with a canary. The test suite plants fake `.env`, `.env.local` (with synthetic AWS/Stripe/Postgres credentials), `server.pem`, `secrets.json`, `~/.ssh/id_rsa`, `~/.aws/credentials`, and an unrelated repository, then proves:
- Kernel `EPERM` (`Operation not permitted`) on every sensitive and out-of-workspace file.
- `git diff --no-index /dev/null .env.local` leaks zero bytes.
- `--read-only` blocks workspace writes.
- Telemetry endpoints are blocked while legitimate inference endpoints are allowed.
- Secret scanner + redacted metadata logger never leak secret values.

---

## Quick Start (macOS)

```bash
git clone https://github.com/abdullahkaraman/ai-cli-privacy-cage.git
cd ai-cli-privacy-cage

# 1. Run the canary & unit test suite (works without mitmproxy)
python3 tests/test_agent_cage.py -v

# 2. (Optional, recommended) Install mitmproxy and enable auto-start LaunchAgent
brew install mitmproxy
./bin/agent-proxy install-service
./bin/agent-proxy status
```

### Usage

```bash
# Caged Codex CLI in the current directory
./bin/agent-cage --target codex --workspace "$PWD" -- codex

# Caged Claude Code in the current directory
./bin/agent-cage --target claude --workspace "$PWD" -- claude

# Caged Gemini CLI in the current directory
./bin/agent-cage --target gemini --workspace "$PWD" -- gemini

# Read-only code review (blocks workspace writes too)
./bin/agent-cage --read-only --workspace "$PWD" -- codex exec "review this repo"

# Ephemeral isolated CODEX_HOME (only auth.json symlinked)
./bin/agent-cage --target codex --isolate-codex-home --workspace "$PWD" -- codex exec "summarize"

# Inspect the generated Seatbelt profile without running anything
./bin/agent-cage --target codex --workspace "$PWD" --print-profile
```

### Shell Wrappers (`~/.zshrc`)

```zsh
export AI_CAGE_DIR="$HOME/path/to/ai-cli-privacy-cage"

claude-caged() {
  "$AI_CAGE_DIR/bin/agent-cage" --target claude --workspace "$PWD" -- claude "$@"
}

codex-caged() {
  "$AI_CAGE_DIR/bin/agent-cage" --target codex --workspace "$PWD" -- codex "$@"
}

gemini-caged() {
  "$AI_CAGE_DIR/bin/agent-cage" --target gemini --workspace "$PWD" -- gemini "$@"
}

agent-proxy() {
  "$AI_CAGE_DIR/bin/agent-proxy" "$@"
}
```

### Inspecting Proxy Logs

```bash
agent-proxy status
agent-proxy logs --blocked
agent-proxy logs --alerts
agent-proxy uninstall-service   # remove LaunchAgent if needed
```

---

## Honest Security Boundaries

We prefer explicit boundaries over false confidence:

- **Desktop GUI apps (`ChatGPT.app`, `Codex.app`, `Claude.app`):** CLI wrappers do **not** confine desktop apps. Do not connect desktop GUI apps to local repositories containing secrets or `.env` files.
- **Intentionally allowed source files:** Normal source files inside `--workspace` (`.py`, `.ts`, etc.) are readable by the CLI so the model can help you code. This tool blocks **unrelated directories, `.env`/secret files, cross-agent profiles, and background telemetry**.
- **macOS `sandbox-exec` status:** Apple marks `sandbox-exec` as deprecated, though it remains functional on current macOS releases. Long-term, we welcome Linux (`bubblewrap` / `landlock`) and container/VM backends.
- **Certificate pinning:** If a future CLI version pins TLS certificates and rejects `NODE_EXTRA_CA_CERTS` / `SSL_CERT_FILE`, Layer 2 proxy interception may fail for that binary — Layer 1 kernel filesystem isolation still holds independently.
- **Past leaks:** Local client logs rarely store past telemetry POST bodies. If you previously ran an uncaged client in a repo with live production secrets, rotating those credentials is the safest move.

---

## Contributing & Roadmap

We would love your help turning `ai-cli-privacy-cage` into the go-to open-source privacy shield for AI developer tools!

**High-impact areas where PRs & issues are welcome:**
- **Linux backend:** Add `bubblewrap` (`bwrap`) and/or `landlock` support so Linux developers get the same kernel-enforced cage.
- **More AI CLIs:** Profiles & hardening for Aider, OpenCode, Cursor CLI, Goose, Cline, etc.
- **Telemetry endpoint database:** Community-verified additions to `BLOCKED_HOST_SUFFIXES` / `BLOCKED_HOST_PATHS` (always with a matching unit test proving legitimate inference still passes).
- **Secret Guard rules:** Better high-precision detectors (Cloudflare, Vercel, Supabase, OpenAI/Anthropic keys, JWTs) with low false-positive rates.
- **Allowlist / config file:** Optional `.cageignore` or user config file for custom sensitive paths.
- **Security review & bypass testing:** Try to break the Seatbelt profile or proxy rules and open an issue or PR with a failing canary test!

**Before opening a PR:**
```bash
python3 tests/test_agent_cage.py -v
```
Keep dependencies minimal, never log raw secret values, and include a canary test for every new rule.

---

## License

[MIT](LICENSE)
