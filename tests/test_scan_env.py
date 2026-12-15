#!/usr/bin/env python3
"""Unit and security tests for scripts/scan_env.py using Python stdlib unittest."""

import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCANNER_PATH = Path(__file__).resolve().parents[1] / "scripts" / "scan_env.py"
SPEC = importlib.util.spec_from_file_location("scan_env", SCANNER_PATH)
assert SPEC is not None and SPEC.loader is not None
scan_env = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(scan_env)


class TestEnvGhostScanner(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_detects_phantom_and_orphan_vars_across_languages(self) -> None:
        (self.root / ".env.example").write_text(
            "PORT=3000\nLEGACY_UNUSED_FLAG=true\n",
            encoding="utf-8",
        )
        (self.root / "server.ts").write_text(
            "const { PORT, DATABASE_URL, JWT_SECRET: secret } = process.env;\n",
            encoding="utf-8",
        )
        (self.root / "worker.py").write_text(
            "import os\nREDIS = os.getenv('REDIS_URL')\n",
            encoding="utf-8",
        )
        (self.root / "Dockerfile").write_text(
            "FROM node:20\nARG NPM_TOKEN\nENV APP_ENV=production\n",
            encoding="utf-8",
        )

        report = scan_env.run_audit(self.root)
        phantom_names = {item["name"] for item in report["phantom_vars"]}

        self.assertEqual(
            phantom_names,
            {"DATABASE_URL", "JWT_SECRET", "REDIS_URL", "NPM_TOKEN", "APP_ENV"},
        )
        self.assertEqual(report["orphan_vars"], ["LEGACY_UNUSED_FLAG"])

    def test_detects_four_space_compose_port_collisions_and_env_passthrough(self) -> None:
        (self.root / ".env.example").write_text("", encoding="utf-8")
        (self.root / "docker-compose.yml").write_text(
            """
services:
    api:
        image: node:20
        ports:
            - "3000:3000"
        environment:
            - STRIPE_SECRET_KEY
    web:
        image: node:20
        ports:
            - "127.0.0.1:3000:8080"
""".strip(),
            encoding="utf-8",
        )

        report = scan_env.run_audit(self.root)
        self.assertEqual(report["summary"]["port_conflict_count"], 1)
        self.assertEqual(report["port_conflicts"][0]["host_port"], "3000")
        phantom_names = {item["name"] for item in report["phantom_vars"]}
        self.assertIn("STRIPE_SECRET_KEY", phantom_names)

    def test_zero_secret_leakage_from_live_env_and_missing_local_detection(self) -> None:
        secret_sentinel = "SUPER_SECRET_VALUE_DO_NOT_LEAK_987654321"
        (self.root / ".env.example").write_text(
            "API_KEY=your_api_key_here\nMISSING_LOCAL_VAR=default_val\n",
            encoding="utf-8",
        )
        (self.root / ".env").write_text(
            f"API_KEY={secret_sentinel}\n",
            encoding="utf-8",
        )
        (self.root / "app.js").write_text(
            "console.log(process.env.API_KEY, process.env.MISSING_LOCAL_VAR);\n",
            encoding="utf-8",
        )

        report = scan_env.run_audit(self.root)
        serialized = json.dumps(report)

        self.assertNotIn(secret_sentinel, serialized)
        self.assertEqual(report["missing_in_local_env"], ["MISSING_LOCAL_VAR"])
        self.assertEqual(report["summary"]["git_exposure_count"], 1)

    def test_detects_high_entropy_and_signature_leaks_in_template(self) -> None:
        (self.root / ".env.example").write_text(
            "OPENAI_API_KEY=sk-proj1234567890abcdefghijklmnop\n"
            "JWT_SECRET=9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08\n"
            "SAFE_SECRET=replace_with_32_char_random_secret\n",
            encoding="utf-8",
        )

        report = scan_env.run_audit(self.root)
        leaked_names = {item["name"] for item in report["leaked_defaults"]}
        self.assertEqual(leaked_names, {"OPENAI_API_KEY", "JWT_SECRET"})

    def test_cli_strict_mode_exit_codes_and_gitignore_protection(self) -> None:
        (self.root / ".gitignore").write_text(".env\n.env.*\n!.env.example\n", encoding="utf-8")
        (self.root / ".env").write_text("PORT=3000\n", encoding="utf-8")
        (self.root / ".env.example").write_text("PORT=3000\n", encoding="utf-8")
        (self.root / "index.js").write_text("console.log(process.env.PORT);\n", encoding="utf-8")

        clean_res = subprocess.run(
            [sys.executable, str(SCANNER_PATH), "--root", str(self.root), "--strict"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(clean_res.returncode, 0)

        (self.root / "index.js").write_text(
            "console.log(process.env.PORT, process.env.NEW_PHANTOM_KEY);\n",
            encoding="utf-8",
        )
        dirty_res = subprocess.run(
            [sys.executable, str(SCANNER_PATH), "--root", str(self.root), "--strict"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(dirty_res.returncode, 2)


if __name__ == "__main__":
    unittest.main()