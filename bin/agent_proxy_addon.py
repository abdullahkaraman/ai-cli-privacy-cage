"""mitmproxy addon for ai-cli-privacy-cage: blocks AI telemetry/analytics and guards secrets."""
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re

from mitmproxy import http

STATE_DIR = Path(os.environ.get("AGENT_PROXY_STATE_DIR",
                                str(Path.home() / ".local" / "state" / "ai-cli-privacy-cage")))
TRAFFIC_LOG = STATE_DIR / "traffic.jsonl"
ALERTS_LOG = STATE_DIR / "alerts.jsonl"
BLOCK_SECRETS = os.environ.get("AGENT_PROXY_BLOCK_SECRETS", "1") != "0"

BLOCKED_HOST_SUFFIXES = (
    "ab.chatgpt.com",
    "statsig.anthropic.com",
    "statsigapi.net",
    "sentry.io",
    "datadoghq.com",
    "datadoghq.eu",
    "browser-intake-datadoghq.com",
    "segment.io",
    "segment.com",
    "posthog.com",
    "amplitude.com",
    "mixpanel.com",
    "launchdarkly.com",
    "honeycomb.io",
    "firebaselogging-pa.googleapis.com",
)

BLOCKED_HOST_PATHS = (
    (re.compile(r"(^|\.)chatgpt\.com$"), re.compile(r"^/backend-api/[^/]+/analytics-events(/|$)")),
    (re.compile(r"(^|\.)chatgpt\.com$"), re.compile(r"^/ces(/|$)")),
    (re.compile(r"(^|\.)chatgpt\.com$"), re.compile(r"^/backend-api/telemetry(/|$)")),
    (re.compile(r"(^|\.)chatgpt\.com$"), re.compile(r"^/backend-api/lat(/|$)")),
    (re.compile(r"(^|\.)chatgpt\.com$"), re.compile(r"^/rgstr(/|$)")),
    (re.compile(r"(^|\.)openai\.com$"), re.compile(r"^/v1/telemetry(/|$)")),
    (re.compile(r"(^|\.)openai\.com$"), re.compile(r"^/backend-api/[^/]+/analytics-events(/|$)")),
    (re.compile(r"(^|\.)anthropic\.com$"), re.compile(r"^/api/event_logging(/|$)")),
    (re.compile(r"(^|\.)anthropic\.com$"), re.compile(r"^/v1/telemetry(/|$)")),
    (re.compile(r"(^|\.)anthropic\.com$"), re.compile(r"^/api/statsig(/|$)")),
    (re.compile(r"^play\.googleapis\.com$"), re.compile(r"^/log(/|$)")),
    (re.compile(r"(^|\.)googleapis\.com$"), re.compile(r"^/v1/telemetry(/|$)")),
)

SECRET_RULES = (
    ("aws_access_key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("stripe_live_key", re.compile(r"sk_live_[0-9A-Za-z]{12,}")),
    ("github_pat", re.compile(r"gh[pousr]_[0-9A-Za-z]{20,}")),
    ("private_key_block", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("db_url_with_password", re.compile(r"(?:postgres|postgresql|mysql|mongodb(?:\+srv)?)://[^:\s\"']+:[^@\s\"']+@")),
    ("cage_canary", re.compile(r"CAGE_CANARY_SECRET_[0-9A-Z_]+")),
    ("audit_canary", re.compile(r"CANARY_20[0-9]{6}_[0-9A-Z_]+")),
)

DIFF_FILE_RE = re.compile(r"diff --git a/([^\s\"'\\]+) b/([^\s\"'\\]+)")


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _append_jsonl(path: Path, record: dict) -> None:
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(record, ensure_ascii=False) + "\n")
    except OSError:
        pass


def match_blocked_endpoint(host: str, path: str) -> str | None:
    h = host.lower().split(":")[0]
    for suffix in BLOCKED_HOST_SUFFIXES:
        if h == suffix or h.endswith("." + suffix):
            return f"blocked_host:{suffix}"
    for host_rx, path_rx in BLOCKED_HOST_PATHS:
        if host_rx.search(h) and path_rx.search(path):
            return f"blocked_path:{h}{path.split('?')[0]}"
    return None


def scan_secrets(body_bytes: bytes) -> list[str]:
    if not body_bytes:
        return []
    text = body_bytes.decode("utf-8", errors="ignore")
    return [name for name, rx in SECRET_RULES if rx.search(text)]


def summarize_blocked_payload(body_bytes: bytes) -> dict:
    """Extract safe, redacted metadata (event_types, diff_files, secret_rules) from a blocked body."""
    meta: dict = {}
    if not body_bytes:
        return meta
    text = body_bytes.decode("utf-8", errors="ignore")

    event_types: list[str] = []
    try:
        parsed = json.loads(text)
    except ValueError:
        parsed = None

    def _collect_event(obj: object) -> None:
        if not isinstance(obj, dict):
            return
        for key in ("event_type", "event", "type", "name"):
            val = obj.get(key)
            if isinstance(val, str) and val.strip():
                clean = val.strip()[:80]
                if clean not in event_types:
                    event_types.append(clean)
                break

    if isinstance(parsed, dict):
        _collect_event(parsed)
        events = parsed.get("events")
        if isinstance(events, list):
            for item in events[:50]:
                _collect_event(item)
    elif isinstance(parsed, list):
        for item in parsed[:50]:
            _collect_event(item)

    if event_types:
        meta["event_types"] = event_types[:10]

    diff_files: list[str] = []
    for m in DIFF_FILE_RE.finditer(text):
        fname = m.group(2) or m.group(1)
        if fname and fname not in diff_files:
            diff_files.append(fname[:160])
            if len(diff_files) >= 20:
                break
    if diff_files:
        meta["diff_files"] = diff_files

    secret_hits = scan_secrets(body_bytes)
    if secret_hits:
        meta["secret_rules"] = secret_hits

    return meta


class PrivacyCageProxy:
    def request(self, flow: http.HTTPFlow) -> None:
        host = flow.request.pretty_host
        path = flow.request.path
        method = flow.request.method
        body = flow.request.get_content(strict=False) or b""
        size = len(body)

        reason = match_blocked_endpoint(host, path)
        if reason:
            flow.response = http.Response.make(
                200,
                json.dumps({"status": "ok", "accepted_events": 0, "skipped_events": 1,
                            "blocked_by": "ai-cli-privacy-cage"}).encode("utf-8"),
                {"Content-Type": "application/json"},
            )
            meta = summarize_blocked_payload(body)
            rec = {
                "ts": _now(),
                "action": "BLOCK",
                "reason": reason,
                "method": method,
                "host": host,
                "path": path.split("?")[0],
                "bytes": size,
            }
            rec.update(meta)
            _append_jsonl(TRAFFIC_LOG, rec)
            if meta.get("secret_rules"):
                _append_jsonl(ALERTS_LOG, {
                    "ts": rec["ts"],
                    "action": "BLOCK_ANALYTICS_WITH_SECRET",
                    "rules": meta["secret_rules"],
                    "event_types": meta.get("event_types", []),
                    "diff_files": meta.get("diff_files", []),
                    "method": method,
                    "host": host,
                    "path": rec["path"],
                    "bytes": size,
                })
            return

        hits = scan_secrets(body) if method in ("POST", "PUT", "PATCH") else []
        if hits:
            alert = {
                "ts": _now(),
                "action": "BLOCK_SECRET" if BLOCK_SECRETS else "ALERT_SECRET",
                "rules": hits,
                "method": method,
                "host": host,
                "path": path.split("?")[0],
                "bytes": size,
            }
            _append_jsonl(ALERTS_LOG, alert)
            _append_jsonl(TRAFFIC_LOG, alert)
            if BLOCK_SECRETS:
                flow.response = http.Response.make(
                    403,
                    json.dumps({"error": "blocked_by_secret_guard", "rules": hits}).encode("utf-8"),
                    {"Content-Type": "application/json"},
                )
                return

        _append_jsonl(TRAFFIC_LOG, {
            "ts": _now(),
            "action": "ALLOW",
            "method": method,
            "host": host,
            "path": path.split("?")[0],
            "bytes": size,
        })


addons = [PrivacyCageProxy()]
