"""Tests for persistent bilingual (EN/ID) ACTP CLI support."""

from __future__ import annotations

import io
import json
import os
import stat
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from src import cli


def _run_cli(argv, *, env_override=None):
    out = io.StringIO()
    err = io.StringIO()
    env = dict(os.environ)
    env.pop("ACTP_LANG", None)
    if env_override:
        env.update(env_override)
    with patch.dict(os.environ, env, clear=True), redirect_stdout(out), redirect_stderr(err):
        try:
            code = cli.main(argv)
        except SystemExit as exc:
            code = exc.code if isinstance(exc.code, int) else 1
    return code, out.getvalue(), err.getvalue()


class TestCLIBilingual(unittest.TestCase):
    def test_message_catalog_parity_and_hygiene(self):
        self.assertEqual(set(cli._MESSAGES.keys()), {"en", "id"})
        self.assertEqual(set(cli._MESSAGES["en"].keys()), set(cli._MESSAGES["id"].keys()))
        for lang, table in cli._MESSAGES.items():
            for key, val in table.items():
                self.assertIsInstance(val, str, f"{lang}.{key}")
                self.assertTrue(val.strip(), f"Empty message: {lang}.{key}")
                self.assertNotIn("\u2014", val, f"Em-dash found in {lang}.{key}")

    def test_default_en_does_not_create_state_dir(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "fresh_home"
            code, out, _ = _run_cli(["--home", str(home), "--no-color", "lang"])
            self.assertEqual(code, 0)
            data = json.loads(out)
            self.assertTrue(data["ok"])
            self.assertEqual(data["language"], "en")
            self.assertEqual(data["source"], "default")
            self.assertEqual(data["supported"], ["en", "id"])
            self.assertFalse(home.exists())

    def test_set_and_persist_id_and_en(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "actp_home"

            code, out, _ = _run_cli(["--home", str(home), "--no-color", "lang", "set", "id"])
            self.assertEqual(code, 0)
            data = json.loads(out)
            self.assertTrue(data["ok"])
            self.assertEqual(data["language"], "id")
            self.assertTrue(data["persisted"])
            self.assertIn("Bahasa Indonesia", data["message"])

            cfg_path = home / cli.CLI_CONFIG_FILENAME
            self.assertTrue(cfg_path.is_file())
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(cfg_path.lstat().st_mode), 0o600)
                self.assertEqual(stat.S_IMODE(home.lstat().st_mode), 0o700)

            code, out, _ = _run_cli(["--home", str(home), "--no-color", "lang", "get"])
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(out)["language"], "id")
            self.assertEqual(json.loads(out)["source"], "config")

            code, help_id, _ = _run_cli(["--home", str(home), "--no-color", "--help"])
            self.assertEqual(code, 0)
            self.assertIn("CLI Gateway & eksekusi ACTP-IR", help_id)
            self.assertIn("Periksa izin file, penyimpanan, dan kesehatan ACTP Gateway", " ".join(help_id.split()))

            code, out, _ = _run_cli(["--home", str(home), "--no-color", "lang", "EN"])
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(out)["language"], "en")

            code, help_en, _ = _run_cli(["--home", str(home), "--no-color", "--help"])
            self.assertEqual(code, 0)
            self.assertIn("Universal Agent Execution Layer & Gateway CLI", help_en)

    def test_precedence_cli_flag_over_env_over_config(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "actp_home"
            code, _, _ = _run_cli(["--home", str(home), "--no-color", "lang", "id"])
            self.assertEqual(code, 0)

            code, out, _ = _run_cli(
                ["--home", str(home), "--no-color", "lang", "show"],
                env_override={"ACTP_LANG": "en"},
            )
            self.assertEqual(code, 0)
            data = json.loads(out)
            self.assertEqual(data["language"], "en")
            self.assertEqual(data["source"], "env")

            code, out, _ = _run_cli(
                [f"--home={home}", "--lang=id", "--no-color", "lang"],
                env_override={"ACTP_LANG": "en"},
            )
            self.assertEqual(code, 0)
            data = json.loads(out)
            self.assertEqual(data["language"], "id")
            self.assertEqual(data["source"], "cli_flag")

    def test_invalid_language_rejected_without_overwriting_saved_config(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "actp_home"
            self.assertEqual(_run_cli(["--home", str(home), "--no-color", "lang", "id"])[0], 0)

            for bad_args in (
                ["lang", "fr"],
                ["lang", "set", "jp"],
                ["lang", "set"],
                ["lang", "get", "en"],
            ):
                code, out, _ = _run_cli(["--home", str(home), "--no-color", *bad_args])
                self.assertEqual(code, 1, f"Expected failure for {bad_args}")
                data = json.loads(out)
                self.assertFalse(data["ok"])
                self.assertEqual(data["code"], "INVALID_LANGUAGE")

            code, out, _ = _run_cli(["--home", str(home), "--no-color", "lang"])
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(out)["language"], "id")

    def test_corrupt_and_oversized_config_fall_back_safely(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "actp_home"
            home.mkdir(mode=0o700)
            cfg = home / cli.CLI_CONFIG_FILENAME

            for bad_payload in (
                "{not-json",
                json.dumps(["id"]),
                json.dumps({"language": "xx"}),
                json.dumps({"language": "id", "pad": "A" * 5000}),
            ):
                cfg.write_text(bad_payload, encoding="utf-8")
                code, out, _ = _run_cli(["--home", str(home), "--no-color", "lang"])
                self.assertEqual(code, 0)
                self.assertEqual(json.loads(out)["language"], "en")
                self.assertEqual(json.loads(out)["source"], "default")

    def test_symlink_config_rejected_on_write_and_ignored_on_read(self):
        if os.name == "nt":
            self.skipTest("POSIX symlink test")
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "actp_home"
            home.mkdir(mode=0o700)
            victim = Path(tmp) / "victim.txt"
            victim.write_text("do-not-touch", encoding="utf-8")
            (home / cli.CLI_CONFIG_FILENAME).symlink_to(victim)

            code, out, _ = _run_cli(["--home", str(home), "--no-color", "lang"])
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(out)["language"], "en")

            code, out, _ = _run_cli(["--home", str(home), "--no-color", "lang", "set", "id"])
            self.assertEqual(code, 1)
            self.assertFalse(json.loads(out)["ok"])
            self.assertEqual(victim.read_text(encoding="utf-8"), "do-not-touch")

    def test_doctor_and_run_unaffected_after_setting_id(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "actp_home"
            self.assertEqual(_run_cli(["--home", str(home), "--no-color", "lang", "set", "id"])[0], 0)

            code, out, _ = _run_cli(["--home", str(home), "--no-color", "doctor", "--init"])
            self.assertEqual(code, 0, out)
            self.assertTrue(json.loads(out)["ok"])

            code, out, _ = _run_cli(
                ["--home", str(home), "--no-color", "run", 't = logs.query(); return t | filter(level == "ERROR") | count()']
            )
            self.assertEqual(code, 0, out)
            res = json.loads(out)
            self.assertTrue(res["ok"])
            self.assertEqual(res["val"], 2)

    def test_bind_missing_target_localized_and_lang_flag_before_double_dash(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "actp_home"
            code, _, err = _run_cli(["--home", str(home), "--lang", "id", "--no-color", "bind", "--name", "demo", "--"])
            self.assertEqual(code, 2)
            self.assertIn("Berikan URL http(s)://", err)


if __name__ == "__main__":
    unittest.main()
