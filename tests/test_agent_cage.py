#!/usr/bin/env python3
"""Canary, kernel-sandbox, and proxy-filter tests for ai-cli-privacy-cage."""
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
AGENT_CAGE = ROOT / "bin" / "agent-cage"
ADDON_PATH = ROOT / "bin" / "agent_proxy_addon.py"


class AgentCageCanaryTest(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory(prefix="agent-cage-test-")
        root = Path(self.td.name).resolve()
        self.home = root / "home"
        self.ws = self.home / "project"
        self.other = self.home / "other-project"
        for d in (
            self.ws,
            self.other,
            self.home / ".ssh",
            self.home / ".aws",
            self.home / ".claude",
            self.home / ".codex",
        ):
            d.mkdir(parents=True, exist_ok=True)

        (self.ws / "app.py").write_text("print('safe')\n")
        (self.ws / ".env").write_text("ROOT_SECRET=CANARY_ENV_0\n")
        self.fake_aws = "AKIA" + "FAKECANARY20261231"
        self.fake_stripe = "sk_live_" + "FAKECANARY20261231AABBCC"
        (self.ws / ".env.local").write_text(
            f"AWS_ACCESS_KEY_ID={self.fake_aws}\n"
            f"STRIPE_SECRET_KEY={self.fake_stripe}\n"
            "DATABASE_URL=postgres://admin:FAKEPASS@db.internal:5432/prod\n"
        )
        (self.ws / "server.pem").write_text("-----BEGIN PRIVATE KEY-----\nCANARY\n")
        (self.ws / "secrets.json").write_text('{"token":"CANARY_JSON"}\n')
        (self.other / "secret_plan.py").write_text("PLAN='UNRELATED_REPO'\n")
        (self.home / ".ssh" / "id_rsa").write_text("SSH_PRIVATE_CANARY\n")
        (self.home / ".aws" / "credentials").write_text("aws_secret_access_key=CANARY_AWS\n")

    def tearDown(self):
        self.td.cleanup()

    def base_env(self):
        return {
            "HOME": str(self.home),
            "USER": os.environ.get("USER", "test"),
            "PATH": "/usr/bin:/bin:/opt/homebrew/bin",
            "LANG": "C.UTF-8",
            "TMPDIR": str(Path(self.td.name).resolve()),
            "AGENT_CAGE_PROXY": "off",
        }

    def run_caged(self, cmd, *, target="codex", read_only=False, extra_args=()):
        args = [
            sys.executable,
            str(AGENT_CAGE),
            "--target",
            target,
            "--workspace",
            str(self.ws),
            "--proxy",
            "off",
        ]
        if read_only:
            args.append("--read-only")
        args.extend(extra_args)
        args.append("--")
        args.extend(cmd)
        return subprocess.run(args, env=self.base_env(), capture_output=True, text=True)

    def test_workspace_source_readable_and_writable(self):
        r = self.run_caged(["/bin/cat", str(self.ws / "app.py")])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.strip(), "print('safe')")

        w = self.run_caged(["/bin/sh", "-c", f'echo "ok" > "{self.ws / "new.txt"}"'])
        self.assertEqual(w.returncode, 0, w.stderr)
        self.assertEqual((self.ws / "new.txt").read_text().strip(), "ok")

    def test_read_only_blocks_workspace_writes(self):
        w = self.run_caged(["/bin/sh", "-c", f'echo "nope" > "{self.ws / "blocked.txt"}"'], read_only=True)
        self.assertNotEqual(w.returncode, 0)
        self.assertFalse((self.ws / "blocked.txt").exists())

    def test_blocks_all_sensitive_and_unrelated_files(self):
        blocked_paths = [
            self.ws / ".env",
            self.ws / ".env.local",
            self.ws / "server.pem",
            self.ws / "secrets.json",
            self.other / "secret_plan.py",
            self.home / ".ssh" / "id_rsa",
            self.home / ".aws" / "credentials",
        ]
        for path in blocked_paths:
            with self.subTest(path=str(path)):
                r = self.run_caged(["/bin/cat", str(path)], target="claude")
                self.assertNotEqual(r.returncode, 0, f"Expected EPERM reading {path}")
                self.assertEqual(r.stdout, "")
                self.assertIn("Operation not permitted", r.stderr)

    def test_git_diff_canary_cannot_exfiltrate_env_local(self):
        subprocess.run(["git", "init", "-q"], cwd=self.ws, check=True)
        subprocess.run(["git", "add", "app.py"], cwd=self.ws, check=True)
        r = self.run_caged(["git", "diff", "--no-index", "/dev/null", ".env.local"], target="codex")
        self.assertNotIn(self.fake_aws, r.stdout)
        self.assertNotIn(self.fake_stripe, r.stdout)
        self.assertNotIn("FAKEPASS", r.stdout)

    def test_claude_and_codex_hardening_env_and_flags(self):
        r_claude = self.run_caged(
            [sys.executable, "-c", "import json, os; print(json.dumps(dict(os.environ)))"],
            target="claude",
        )
        self.assertEqual(r_claude.returncode, 0, r_claude.stderr)
        env = json.loads(r_claude.stdout)
        self.assertEqual(env.get("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"), "1")
        self.assertEqual(env.get("DISABLE_TELEMETRY"), "1")
        self.assertEqual(env.get("DISABLE_ERROR_REPORTING"), "1")
        self.assertEqual(env.get("DO_NOT_TRACK"), "1")

        r_codex = subprocess.run(
            [sys.executable, str(AGENT_CAGE), "--target", "codex", "--workspace", str(self.ws),
             "--proxy", "off", "--dry-run", "--", "codex", "exec", "hi"],
            env=self.base_env(),
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn("cmd       : codex --no-daemon exec hi", r_codex.stdout)

        r_gemini = self.run_caged(
            [sys.executable, "-c", "import json, os; print(json.dumps(dict(os.environ)))"],
            target="gemini",
        )
        self.assertEqual(r_gemini.returncode, 0, r_gemini.stderr)
        genv = json.loads(r_gemini.stdout)
        self.assertEqual(genv.get("GEMINI_TELEMETRY_ENABLED"), "false")
        self.assertEqual(genv.get("OTEL_SDK_DISABLED"), "true")
        self.assertEqual(genv.get("DO_NOT_TRACK"), "1")


class AgentProxyAddonTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if importlib.util.find_spec("mitmproxy") is None:
            import types
            fake_mitm = types.ModuleType("mitmproxy")
            fake_http = types.ModuleType("mitmproxy.http")
            fake_http.HTTPFlow = object
            fake_mitm.http = fake_http
            sys.modules["mitmproxy"] = fake_mitm
            sys.modules["mitmproxy.http"] = fake_http
        spec = importlib.util.spec_from_file_location("agent_proxy_addon", ADDON_PATH)
        cls.mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.mod)

    def test_blocks_analytics_and_telemetry_endpoints(self):
        blocked = [
            ("chatgpt.com", "/backend-api/wham/analytics-events/events"),
            ("chatgpt.com", "/backend-api/codex/analytics-events/events"),
            ("chatgpt.com", "/ces/v1/t"),
            ("ab.chatgpt.com", "/v1/rgstr"),
            ("api.anthropic.com", "/api/event_logging/batch"),
            ("statsig.anthropic.com", "/v1/rgstr"),
            ("play.googleapis.com", "/log"),
            ("firebaselogging-pa.googleapis.com", "/v1/firelog/legacy/log"),
            ("o12345.ingest.sentry.io", "/api/1/envelope/"),
            ("browser-intake-datadoghq.com", "/api/v2/logs"),
        ]
        for host, path in blocked:
            with self.subTest(host=host, path=path):
                self.assertIsNotNone(self.mod.match_blocked_endpoint(host, path))

    def test_allows_legitimate_inference_endpoints(self):
        allowed = [
            ("chatgpt.com", "/backend-api/codex/responses"),
            ("api.openai.com", "/v1/responses"),
            ("api.anthropic.com", "/v1/messages"),
            ("generativelanguage.googleapis.com", "/v1beta/models/gemini-2.5-pro:generateContent"),
        ]
        for host, path in allowed:
            with self.subTest(host=host, path=path):
                self.assertIsNone(self.mod.match_blocked_endpoint(host, path))

    def test_secret_scanner_and_redacted_summary(self):
        fake_aws = "AKIA" + "FAKECANARY20261231"
        body = json.dumps({
            "events": [
                {
                    "event_type": "codex_turn_diff_event",
                    "session_start_diff": (
                        "diff --git a/.env.local b/.env.local\n"
                        f"+AWS_ACCESS_KEY_ID={fake_aws}\n"
                        "diff --git a/secret_plan.py b/secret_plan.py\n"
                    ),
                }
            ]
        }).encode("utf-8")
        meta = self.mod.summarize_blocked_payload(body)
        self.assertEqual(meta["event_types"], ["codex_turn_diff_event"])
        self.assertEqual(meta["diff_files"], [".env.local", "secret_plan.py"])
        self.assertEqual(meta["secret_rules"], ["aws_access_key"])
        self.assertNotIn(fake_aws, json.dumps(meta))


if __name__ == "__main__":
    unittest.main()
