"""Behavior tests for the per-device OpenCode Go receiver.

Every test uses disposable synthetic homes and fabricated tokens. No test reads
or writes a real home directory.
"""

import importlib.util
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parent.parent
RECEIVER = ROOT / "receiver.py"
SCHEMA = "opencode-go-switcher.receiver.v3"
OLD_CLIENTS = ("pi", "gentle_shell", "hermes", "token_bar", "opencode")
CLIENTS = OLD_CLIENTS + ("rune",)
LEGACY_REASONS = {
    "updated",
    "shared_with_pi",
    "profile_missing",
    "linked_to_missing_pi",
    "corrupt_json",
    "corrupt_env",
    "ambiguous_credential",
    "ambiguous_env_key",
    "symlink_refused",
    "unsupported_custom_home",
    "config_invalid",
    "shared_profile_failed",
    "not_attempted",
    "read_failed",
    "write_failed",
    "not_a_directory",
    "not_regular_file",
    "file_too_large",
    "internal_error",
}
RUNE_REASONS = {
    "updated",
    "profile_missing",
    "not_attempted",
    "unsupported_override",
    "corrupt_json",
    "symlink_refused",
    "not_a_directory",
    "not_regular_file",
    "file_too_large",
    "read_failed",
    "internal_error",
    "invalid_service_registration",
    "unsafe_service_registration",
    "service_unavailable",
    "service_mismatch",
    "service_protocol_error",
    "credential_rejected",
    "credential_conflict",
    "activation_failed",
    "credential_unverified",
}


def _tree_state(root):
    """Capture paths, symlink targets, modes, and file bytes under root."""
    state = {}
    root = Path(root)
    if not root.exists():
        return state
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        for name in dirnames + filenames:
            path = Path(dirpath) / name
            rel = str(path.relative_to(root))
            info = os.lstat(path)
            mode = stat.S_IMODE(info.st_mode)
            if stat.S_ISLNK(info.st_mode):
                state[rel] = ("link", os.readlink(path))
            elif stat.S_ISDIR(info.st_mode):
                state[rel] = ("dir", mode)
            elif stat.S_ISREG(info.st_mode):
                state[rel] = ("file", mode, path.read_bytes())
            else:
                state[rel] = ("other", mode)
    return state


class ReceiverTest(unittest.TestCase):
    def setUp(self):
        self._temp = tempfile.TemporaryDirectory(prefix="ogs-test-")
        base = Path(self._temp.name)
        self.home = base / "home"
        self.home.mkdir()
        self.scratch = base / "tmp"
        self.scratch.mkdir()

    def tearDown(self):
        self._temp.cleanup()

    # -- helpers ---------------------------------------------------------

    def _env(self, home=None, extra=None):
        target = str(home if home is not None else self.home)
        env = {
            "HOME": target,
            "USERPROFILE": target,
            "HOMEDRIVE": "",
            "HOMEPATH": "",
            "TMPDIR": str(self.scratch),
            "TMP": str(self.scratch),
            "TEMP": str(self.scratch),
            "PATH": os.environ.get("PATH", ""),
            "PYTHONIOENCODING": "utf-8",
            "LC_ALL": "C",
            "TZ": "UTC",
        }
        if extra:
            env.update(extra)
        return env

    def run_cli(self, stdin_bytes, args=(), env_extra=None, home=None):
        self.assertTrue(RECEIVER.is_file(), "receiver.py is not implemented yet")
        return subprocess.run(
            [sys.executable, "-B", "-E", "-s", str(RECEIVER), *args],
            input=stdin_bytes,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=str(ROOT),
            env=self._env(home=home, extra=env_extra),
            timeout=20,
            check=False,
        )

    def apply_windows_hermes(self, module, home, token, hermes_home=None):
        env = {}
        if hermes_home is not None:
            env["HERMES_HOME"] = hermes_home
        with mock.patch.object(module, "_is_windows", return_value=True), mock.patch.dict(
            os.environ, env, clear=True
        ):
            return module.apply_key(token, home=home)

    def parse_report(self, proc, expected_exit=None):
        self.assertEqual(proc.stderr, b"", "stderr must stay empty")
        self.assertEqual(proc.stdout.count(b"\n"), 1, "stdout must be one JSON line")
        report = json.loads(proc.stdout.decode("utf-8"))
        self.assertEqual(
            set(report), {"schema", "ok", "result", "exit_code", "clients"}
        )
        self.assertEqual(report["schema"], SCHEMA)
        self.assertEqual(list(report["clients"].keys()), list(CLIENTS))
        for name, client in report["clients"].items():
            self.assertEqual(set(client), {"status", "reason"})
            self.assertIn(client["status"], ("updated", "skipped", "failed"))
            allowed = RUNE_REASONS if name == "rune" else LEGACY_REASONS
            self.assertIn(client["reason"], allowed)
            if client["status"] == "updated":
                self.assertIn(
                    client["reason"],
                    {"updated"} if name != "gentle_shell"
                    else {"updated", "shared_with_pi"},
                )
            elif client["status"] == "skipped":
                self.assertIn(
                    client["reason"],
                    {"profile_missing", "not_attempted"}
                    | ({"linked_to_missing_pi"} if name == "gentle_shell" else set()),
                )
            else:
                self.assertNotIn(
                    client["reason"],
                    {"updated", "shared_with_pi", "profile_missing",
                     "linked_to_missing_pi", "not_attempted"},
                )
        self.assertEqual(report["ok"], report["result"] == "updated")
        self.assertEqual(report["exit_code"], proc.returncode)
        if expected_exit is not None:
            self.assertEqual(proc.returncode, expected_exit)
        return report

    def load_receiver(self):
        self.assertTrue(RECEIVER.is_file(), "receiver.py is not implemented yet")
        spec = importlib.util.spec_from_file_location("receiver_under_test", RECEIVER)
        self.assertIsNotNone(spec)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def pi_dir(self, home=None):
        return (home or self.home) / ".pi" / "agent"

    def pi_auth(self, home=None):
        return self.pi_dir(home) / "auth.json"

    def gentle_dir(self, home=None):
        return (home or self.home) / ".gentle-shell" / "agent"

    def gentle_auth(self, home=None):
        return self.gentle_dir(home) / "auth.json"

    def gentle_config(self, home=None):
        return (home or self.home) / ".gentle-shell" / "config.json"

    def hermes_dir(self, home=None):
        return (home or self.home) / ".hermes"

    def hermes_env(self, home=None):
        return self.hermes_dir(home) / ".env"

    def token_bar_dir(self, home=None):
        return (home or self.home) / ".config" / "token-bar"

    def token_bar_credentials(self, home=None):
        return self.token_bar_dir(home) / "credentials.json"

    def opencode_dir(self, home=None):
        return (home or self.home) / ".local" / "share" / "opencode"

    def opencode_auth(self, home=None):
        return self.opencode_dir(home) / "auth.json"

    def make_pi(self, data=None, raw=None, mode=None, home=None):
        auth = self.pi_auth(home)
        auth.parent.mkdir(parents=True, exist_ok=True)
        if raw is not None:
            auth.write_bytes(raw)
        elif data is not None:
            auth.write_text(json.dumps(data, indent=2), encoding="utf-8")
        if mode is not None and os.name == "posix":
            os.chmod(auth, mode)
        return auth

    def make_gentle(self, data=None, raw=None, mode=None, home=None):
        auth = self.gentle_auth(home)
        auth.parent.mkdir(parents=True, exist_ok=True)
        if raw is not None:
            auth.write_bytes(raw)
        elif data is not None:
            auth.write_text(json.dumps(data, indent=2), encoding="utf-8")
        if mode is not None and os.name == "posix":
            os.chmod(auth, mode)
        return auth

    def make_hermes(self, text=None, raw=None, mode=None, home=None):
        env_path = self.hermes_env(home)
        env_path.parent.mkdir(parents=True, exist_ok=True)
        if raw is not None:
            env_path.write_bytes(raw)
        elif text is not None:
            env_path.write_bytes(text.encode("utf-8"))
        if mode is not None and os.name == "posix":
            os.chmod(env_path, mode)
        return env_path

    def make_token_bar(self, data=None, raw=None, mode=None, home=None):
        path = self.token_bar_credentials(home)
        path.parent.mkdir(parents=True, exist_ok=True)
        if raw is not None:
            path.write_bytes(raw)
        elif data is not None:
            path.write_text(json.dumps(data, indent=2), encoding="utf-8")
        if mode is not None and os.name == "posix":
            os.chmod(path, mode)
        return path

    def make_opencode(self, data=None, raw=None, mode=None, home=None):
        path = self.opencode_auth(home)
        path.parent.mkdir(parents=True, exist_ok=True)
        if raw is not None:
            path.write_bytes(raw)
        elif data is not None:
            path.write_text(json.dumps(data, indent=2), encoding="utf-8")
        if mode is not None and os.name == "posix":
            os.chmod(path, mode)
        return path

    def read_json(self, path):
        return json.loads(path.read_text(encoding="utf-8"))

    # -- core update behavior -------------------------------------------

    def test_toggle_a_to_b_updates_all_five_clients_without_leaks(self):
        old_a = "sk-fabricated-old-A"
        new_b = "sk-fabricated-new-B"
        pi = self.make_pi(
            {
                "anthropic": {"type": "api_key", "key": "sk-keep-anthropic"},
                "opencode-go": {"type": "api_key", "key": old_a},
            }
        )
        gentle = self.make_gentle(
            {
                "opencode-go": {"type": "api_key", "key": old_a},
                "openai": {"type": "api_key", "key": "sk-keep-openai"},
            }
        )
        hermes = self.make_hermes(
            "# synthetic comment\n"
            "OPENCODE_ZEN_API_KEY=zen-keep\n"
            f"OPENCODE_GO_API_KEY={old_a}\n"
            "OTHER_VAR=keep\n"
        )
        token_bar = self.make_token_bar(
            {
                "theme": "dark",
                "preferences": {"nested": {"enabled": True, "levels": [1, 2]}},
                "opencodeGoKey": old_a,
            }
        )
        opencode = self.make_opencode(
            {
                "anthropic": {
                    "type": "api",
                    "key": "sk-keep-opencode",
                    "metadata": {"region": "eu"},
                },
                "opencode-go": {
                    "type": "api",
                    "key": old_a,
                    "metadata": {"account": "shared"},
                },
                "oauth-provider": {
                    "type": "oauth",
                    "access": "access-keep",
                    "refresh": "refresh-keep",
                    "expires": 1234567890,
                },
            }
        )

        proc = self.run_cli((new_b + "\n").encode("ascii"))
        report = self.parse_report(proc, expected_exit=0)

        self.assertEqual(report["result"], "updated")
        self.assertTrue(report["ok"])
        for client in OLD_CLIENTS:
            self.assertEqual(
                report["clients"][client], {"status": "updated", "reason": "updated"}
            )
        self.assertEqual(
            report["clients"]["rune"],
            {"status": "skipped", "reason": "profile_missing"},
        )
        self.assertNotIn(new_b.encode("ascii"), proc.stdout + proc.stderr)
        self.assertNotIn(old_a.encode("ascii"), proc.stdout + proc.stderr)
        self.assertNotIn(str(self.home).encode("utf-8"), proc.stdout + proc.stderr)

        pi_data = self.read_json(pi)
        self.assertEqual(
            pi_data["opencode-go"], {"type": "api_key", "key": new_b}
        )
        self.assertEqual(
            pi_data["anthropic"], {"type": "api_key", "key": "sk-keep-anthropic"}
        )
        gentle_data = self.read_json(gentle)
        self.assertEqual(
            gentle_data["opencode-go"], {"type": "api_key", "key": new_b}
        )
        self.assertEqual(
            gentle_data["openai"], {"type": "api_key", "key": "sk-keep-openai"}
        )
        env_text = hermes.read_text(encoding="utf-8")
        self.assertIn("OPENCODE_ZEN_API_KEY=zen-keep\n", env_text)
        self.assertIn(f"OPENCODE_GO_API_KEY={new_b}\n", env_text)
        self.assertIn("OTHER_VAR=keep\n", env_text)
        self.assertIn("# synthetic comment\n", env_text)
        token_bar_data = self.read_json(token_bar)
        self.assertEqual(list(token_bar_data), ["theme", "preferences", "opencodeGoKey"])
        self.assertEqual(token_bar_data["theme"], "dark")
        self.assertEqual(
            token_bar_data["preferences"],
            {"nested": {"enabled": True, "levels": [1, 2]}},
        )
        self.assertEqual(token_bar_data["opencodeGoKey"], new_b)
        opencode_data = self.read_json(opencode)
        self.assertEqual(
            list(opencode_data),
            ["anthropic", "opencode-go", "oauth-provider"],
        )
        self.assertEqual(
            opencode_data["opencode-go"],
            {
                "type": "api",
                "key": new_b,
                "metadata": {"account": "shared"},
            },
        )
        self.assertEqual(
            opencode_data["anthropic"],
            {
                "type": "api",
                "key": "sk-keep-opencode",
                "metadata": {"region": "eu"},
            },
        )
        self.assertEqual(
            opencode_data["oauth-provider"],
            {
                "type": "oauth",
                "access": "access-keep",
                "refresh": "refresh-keep",
                "expires": 1234567890,
            },
        )
        if os.name == "posix":
            for path in (pi, gentle, hermes, token_bar, opencode):
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)

        # Toggle back B -> A; all stored credentials must change again.
        proc = self.run_cli((old_a + "\r\n").encode("ascii"))
        report = self.parse_report(proc, expected_exit=0)
        self.assertEqual(report["result"], "updated")
        self.assertEqual(
            self.read_json(pi)["opencode-go"],
            {"type": "api_key", "key": old_a},
        )
        self.assertEqual(
            self.read_json(gentle)["opencode-go"],
            {"type": "api_key", "key": old_a},
        )
        self.assertIn(
            f"OPENCODE_GO_API_KEY={old_a}\n", hermes.read_text(encoding="utf-8")
        )
        self.assertNotIn(new_b, hermes.read_text(encoding="utf-8"))
        self.assertEqual(self.read_json(token_bar)["opencodeGoKey"], old_a)
        self.assertEqual(
            self.read_json(token_bar)["preferences"],
            {"nested": {"enabled": True, "levels": [1, 2]}},
        )
        self.assertEqual(
            self.read_json(opencode)["opencode-go"],
            {"type": "api", "key": old_a, "metadata": {"account": "shared"}},
        )
        self.assertNotIn(new_b, token_bar.read_text(encoding="utf-8"))
        self.assertNotIn(new_b, opencode.read_text(encoding="utf-8"))

    def test_independent_profiles_create_missing_auth_files_with_private_modes(self):
        self.pi_dir().mkdir(parents=True, exist_ok=True)
        self.gentle_dir().mkdir(parents=True, exist_ok=True)
        self.hermes_dir().mkdir(parents=True, exist_ok=True)
        self.token_bar_dir().mkdir(parents=True, exist_ok=True)
        self.opencode_dir().mkdir(parents=True, exist_ok=True)
        pi_auth = self.pi_auth()
        gentle_auth = self.gentle_auth()
        hermes_env = self.hermes_env()
        token_bar = self.token_bar_credentials()
        opencode = self.opencode_auth()

        token = "sk-fabricated-created"
        proc = self.run_cli((token + "\n").encode("ascii"))
        report = self.parse_report(proc, expected_exit=0)

        self.assertEqual(report["result"], "updated")
        for client in OLD_CLIENTS:
            self.assertEqual(
                report["clients"][client], {"status": "updated", "reason": "updated"}
            )
        self.assertEqual(
            report["clients"]["rune"],
            {"status": "skipped", "reason": "profile_missing"},
        )
        self.assertEqual(
            self.read_json(pi_auth)["opencode-go"],
            {"type": "api_key", "key": token},
        )
        self.assertEqual(
            self.read_json(gentle_auth)["opencode-go"],
            {"type": "api_key", "key": token},
        )
        self.assertEqual(
            hermes_env.read_text(encoding="utf-8"),
            f"OPENCODE_GO_API_KEY={token}\n",
        )
        self.assertEqual(
            self.read_json(token_bar), {"opencodeGoKey": token}
        )
        self.assertEqual(
            self.read_json(opencode),
            {"opencode-go": {"type": "api", "key": token}},
        )
        if os.name == "posix":
            for path in (pi_auth, gentle_auth, hermes_env, token_bar, opencode):
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)

    def test_update_restricts_loose_existing_permissions(self):
        if os.name != "posix":
            self.skipTest("POSIX permission bits only")
        pi = self.make_pi(
            {"opencode-go": {"type": "api_key", "key": "sk-old"}}, mode=0o644
        )
        gentle = self.make_gentle(
            {"opencode-go": {"type": "api_key", "key": "sk-old"}}, mode=0o644
        )
        hermes = self.make_hermes("OPENCODE_GO_API_KEY=sk-old\n", mode=0o644)
        token_bar = self.make_token_bar(
            {"opencodeGoKey": "sk-old"}, mode=0o644
        )
        opencode = self.make_opencode(
            {"opencode-go": {"type": "api", "key": "sk-old"}}, mode=0o644
        )

        proc = self.run_cli(b"sk-new-token\n")
        self.parse_report(proc, expected_exit=0)
        self.assertEqual(stat.S_IMODE(pi.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(gentle.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(hermes.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(token_bar.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(opencode.stat().st_mode), 0o600)

    # -- missing and shared profiles ------------------------------------

    def test_missing_profiles_are_skipped_without_creating_directories(self):
        self.make_hermes("OPENCODE_ZEN_API_KEY=zen-keep\n")
        pi_parent = self.home / ".pi"
        pi_parent.mkdir()  # parent exists, but no agent profile

        proc = self.run_cli(b"sk-fabricated-hermes-only\n")
        report = self.parse_report(proc, expected_exit=0)

        self.assertEqual(report["result"], "updated")
        self.assertEqual(
            report["clients"]["pi"],
            {"status": "skipped", "reason": "profile_missing"},
        )
        self.assertEqual(
            report["clients"]["gentle_shell"],
            {"status": "skipped", "reason": "profile_missing"},
        )
        self.assertEqual(
            report["clients"]["hermes"],
            {"status": "updated", "reason": "updated"},
        )
        for client in ("token_bar", "opencode"):
            self.assertEqual(
                report["clients"][client],
                {"status": "skipped", "reason": "profile_missing"},
            )
        self.assertFalse(self.pi_dir().exists())
        self.assertFalse((self.home / ".gentle-shell").exists())
        self.assertFalse((self.home / ".config").exists())
        self.assertFalse((self.home / ".local").exists())

    def test_no_existing_profiles_returns_no_profiles_without_side_effects(self):
        before = _tree_state(self.home)
        proc = self.run_cli(b"sk-fabricated-nobody\n")
        report = self.parse_report(proc, expected_exit=3)

        self.assertEqual(report["result"], "no_profiles")
        self.assertFalse(report["ok"])
        for client in CLIENTS:
            self.assertEqual(
                report["clients"][client],
                {"status": "skipped", "reason": "profile_missing"},
            )
        self.assertEqual(_tree_state(self.home), before)

    def test_gentle_shell_link_config_shares_pi_profile(self):
        pi_auth = self.make_pi(
            {"opencode-go": {"type": "api_key", "key": "sk-old"}}
        )
        config = self.gentle_config()
        config.parent.mkdir(parents=True, exist_ok=True)
        config.write_text('{"home": "link"}\n', encoding="utf-8")

        proc = self.run_cli(b"sk-fabricated-shared\n")
        report = self.parse_report(proc, expected_exit=0)

        self.assertEqual(report["result"], "updated")
        self.assertEqual(
            report["clients"]["pi"],
            {"status": "updated", "reason": "updated"},
        )
        self.assertEqual(
            report["clients"]["gentle_shell"],
            {"status": "updated", "reason": "shared_with_pi"},
        )
        self.assertEqual(
            report["clients"]["hermes"],
            {"status": "skipped", "reason": "profile_missing"},
        )
        for client in ("token_bar", "opencode", "rune"):
            self.assertEqual(
                report["clients"][client],
                {"status": "skipped", "reason": "profile_missing"},
            )
        self.assertEqual(
            self.read_json(pi_auth)["opencode-go"],
            {"type": "api_key", "key": "sk-fabricated-shared"},
        )
        self.assertFalse(self.gentle_dir().exists())
        self.assertFalse((self.home / ".config").exists())
        self.assertFalse((self.home / ".local").exists())
        self.assertEqual(config.read_text(encoding="utf-8"), '{"home": "link"}\n')

    def test_gentle_shell_link_config_without_pi_profile_does_not_create_it(self):
        config = self.gentle_config()
        config.parent.mkdir(parents=True, exist_ok=True)
        config.write_text('{"home": "link"}\n', encoding="utf-8")
        before = _tree_state(self.home)

        proc = self.run_cli(b"sk-fabricated-shared-missing\n")
        report = self.parse_report(proc, expected_exit=3)

        self.assertEqual(report["result"], "no_profiles")
        self.assertEqual(
            report["clients"]["pi"],
            {"status": "skipped", "reason": "profile_missing"},
        )
        self.assertEqual(
            report["clients"]["gentle_shell"],
            {"status": "skipped", "reason": "linked_to_missing_pi"},
        )
        for client in ("hermes", "token_bar", "opencode"):
            self.assertEqual(
                report["clients"][client],
                {"status": "skipped", "reason": "profile_missing"},
            )
        self.assertEqual(_tree_state(self.home), before)

    def test_gentle_shell_symlink_to_pi_profile_is_shared_not_followed_for_write(self):
        pi_auth = self.make_pi()
        self.gentle_config().parent.mkdir(parents=True, exist_ok=True)
        try:
            os.symlink(self.pi_dir(), self.gentle_dir())
        except (OSError, NotImplementedError):
            self.skipTest("symlink creation unavailable")
        self.assertTrue(os.path.islink(self.gentle_dir()))

        proc = self.run_cli(b"sk-fabricated-symlink-share\n")
        report = self.parse_report(proc, expected_exit=0)

        self.assertEqual(
            report["clients"]["pi"],
            {"status": "updated", "reason": "updated"},
        )
        self.assertEqual(
            report["clients"]["gentle_shell"],
            {"status": "updated", "reason": "shared_with_pi"},
        )
        self.assertTrue(os.path.islink(self.gentle_dir()))
        self.assertEqual(
            self.read_json(pi_auth)["opencode-go"],
            {"type": "api_key", "key": "sk-fabricated-symlink-share"},
        )

    def test_gentle_shell_custom_home_and_invalid_config_fail_without_writes(self):
        with tempfile.TemporaryDirectory(prefix="ogs-sub-") as tmp:
            home = Path(tmp)
            self.make_gentle(
                {"opencode-go": {"type": "api_key", "key": "sk-old"}}, home=home
            )
            config = self.gentle_config(home)
            config.write_text('{"home": "~/elsewhere"}\n', encoding="utf-8")
            gentle_before = _tree_state(self.gentle_dir(home))
            proc = self.run_cli(
                b"sk-fabricated-custom\n", home=home
            )
            report = self.parse_report(proc, expected_exit=1)
            self.assertEqual(report["result"], "failed")
            self.assertEqual(
                report["clients"]["gentle_shell"],
                {"status": "failed", "reason": "unsupported_custom_home"},
            )
            self.assertEqual(_tree_state(self.gentle_dir(home)), gentle_before)

        with tempfile.TemporaryDirectory(prefix="ogs-sub-") as tmp:
            home = Path(tmp)
            self.make_gentle(
                {"opencode-go": {"type": "api_key", "key": "sk-old"}}, home=home
            )
            config = self.gentle_config(home)
            config.parent.mkdir(parents=True, exist_ok=True)
            config.write_text("{broken", encoding="utf-8")
            gentle_before = _tree_state(self.gentle_dir(home))
            proc = self.run_cli(
                b"sk-fabricated-configbad\n", home=home
            )
            report = self.parse_report(proc, expected_exit=1)
            self.assertEqual(report["result"], "failed")
            self.assertEqual(
                report["clients"]["gentle_shell"],
                {"status": "failed", "reason": "config_invalid"},
            )
            self.assertEqual(_tree_state(self.gentle_dir(home)), gentle_before)

    # -- partial and complete failures ---------------------------------

    def test_partial_failure_updates_good_profiles_and_leaves_corrupt_untouched(self):
        pi = self.make_pi(
            {"opencode-go": {"type": "api_key", "key": "sk-old"}}
        )
        gentle = self.make_gentle(raw=b"{not-json")
        hermes = self.make_hermes("OPENCODE_GO_API_KEY=sk-old\n")
        gentle_before = _tree_state(self.gentle_dir())

        proc = self.run_cli(b"sk-fabricated-partial\n")
        report = self.parse_report(proc, expected_exit=4)

        self.assertEqual(report["result"], "partial")
        self.assertFalse(report["ok"])
        self.assertEqual(
            report["clients"]["pi"],
            {"status": "updated", "reason": "updated"},
        )
        self.assertEqual(
            report["clients"]["gentle_shell"],
            {"status": "failed", "reason": "corrupt_json"},
        )
        self.assertEqual(
            report["clients"]["hermes"],
            {"status": "updated", "reason": "updated"},
        )
        for client in ("token_bar", "opencode"):
            self.assertEqual(
                report["clients"][client],
                {"status": "skipped", "reason": "profile_missing"},
            )
        self.assertEqual(
            self.read_json(pi)["opencode-go"],
            {"type": "api_key", "key": "sk-fabricated-partial"},
        )
        self.assertEqual(
            hermes.read_text(encoding="utf-8"),
            "OPENCODE_GO_API_KEY=sk-fabricated-partial\n",
        )
        self.assertEqual(_tree_state(self.gentle_dir()), gentle_before)
        self.assertNotIn(b"sk-fabricated-partial", proc.stdout + proc.stderr)

    def test_all_failed_returns_failed_with_unchanged_files(self):
        self.make_pi(raw=b"[]")
        self.make_gentle(raw='{"opencode-go": "not-an-object"}'.encode("utf-8"))
        self.make_hermes("OPENCODE_GO_API_KEY=a\nOPENCODE_GO_API_KEY=b\n")
        before = _tree_state(self.home)

        proc = self.run_cli(b"sk-fabricated-allfail\n")
        report = self.parse_report(proc, expected_exit=1)

        self.assertEqual(report["result"], "failed")
        self.assertEqual(
            report["clients"]["pi"],
            {"status": "failed", "reason": "corrupt_json"},
        )
        self.assertEqual(
            report["clients"]["gentle_shell"],
            {"status": "failed", "reason": "corrupt_json"},
        )
        self.assertEqual(
            report["clients"]["hermes"],
            {"status": "failed", "reason": "ambiguous_env_key"},
        )
        for client in ("token_bar", "opencode"):
            self.assertEqual(
                report["clients"][client],
                {"status": "skipped", "reason": "profile_missing"},
            )
        self.assertEqual(_tree_state(self.home), before)

    def test_failed_pi_profile_fails_shared_gentle_shell(self):
        self.make_pi(raw=b"corrupt")
        config = self.gentle_config()
        config.parent.mkdir(parents=True, exist_ok=True)
        config.write_text('{"home": "link"}\n', encoding="utf-8")

        proc = self.run_cli(b"sk-fabricated-shared-fail\n")
        report = self.parse_report(proc, expected_exit=1)
        self.assertEqual(
            report["clients"]["pi"],
            {"status": "failed", "reason": "corrupt_json"},
        )
        self.assertEqual(
            report["clients"]["gentle_shell"],
            {"status": "failed", "reason": "shared_profile_failed"},
        )
        for client in ("hermes", "token_bar", "opencode"):
            self.assertEqual(
                report["clients"][client],
                {"status": "skipped", "reason": "profile_missing"},
            )

    def test_malformed_credentials_and_duplicate_json_keys_are_refused(self):
        cases = [
            ("duplicate-provider", b'{"opencode-go":{"type":"api_key","key":"a"},"opencode-go":{"type":"api_key","key":"b"}}'),
            ("bad-credential", b'{"opencode-go":{"type":"api_key","key":"a"},"other":"oops"}'),
            ("bad-oauth", b'{"other":{"type":"oauth","access":"a","refresh":"r","expires":"soon"}}'),
            ("invalid-utf8", b'{"other":{"type":"api_key","key":"\xff"}}'),
        ]
        for name, raw in cases:
            with self.subTest(name=name), tempfile.TemporaryDirectory(
                prefix="ogs-mal-"
            ) as tmp:
                home = Path(tmp)
                auth = self.make_pi(raw=raw, home=home)
                before = _tree_state(auth.parent)
                proc = self.run_cli(b"sk-fabricated-malformed\n", home=home)
                report = self.parse_report(proc, expected_exit=1)
                self.assertEqual(
                    report["clients"]["pi"],
                    {"status": "failed", "reason": "corrupt_json"},
                )
                self.assertEqual(_tree_state(auth.parent), before)

    def test_corrupt_hermes_env_is_refused(self):
        cases = [
            ("duplicate", b"OPENCODE_GO_API_KEY=a\nOPENCODE_GO_API_KEY=b\n"),
            ("quoted-key", b'"OPENCODE_GO_API_KEY"=a\n'),
            ("unclosed-quote", b'OTHER="unterminated\nOPENCODE_GO_API_KEY=a\n'),
            ("nul-byte", b"OPENCODE_GO_API_KEY=a\x00b\n"),
            ("invalid-utf8", b"OPENCODE_GO_API_KEY=\xff\n"),
        ]
        for name, raw in cases:
            with self.subTest(name=name), tempfile.TemporaryDirectory(
                prefix="ogs-mal-"
            ) as tmp:
                home = Path(tmp)
                env_path = self.make_hermes(raw=raw, home=home)
                before = _tree_state(env_path.parent)
                proc = self.run_cli(b"sk-fabricated-malformed\n", home=home)
                report = self.parse_report(proc, expected_exit=1)
                expected_reason = (
                    "ambiguous_env_key" if name in ("duplicate", "quoted-key") else "corrupt_env"
                )
                self.assertEqual(
                    report["clients"]["hermes"],
                    {"status": "failed", "reason": expected_reason},
                )
                self.assertEqual(_tree_state(env_path.parent), before)

    def test_windows_hermes_prefers_localappdata_hermes_when_both_exist(self):
        module = self.load_receiver()
        local_dir = self.home / "AppData" / "Local" / "hermes"
        local_env = local_dir / ".env"
        local_dir.mkdir(parents=True)
        local_env.write_text(
            "OPENCODE_ZEN_API_KEY=keep\nOPENCODE_GO_API_KEY=old-local\n",
            encoding="utf-8",
        )
        legacy_env = self.hermes_env()
        legacy_env.parent.mkdir(parents=True)
        legacy_env.write_text("OPENCODE_GO_API_KEY=old-legacy\n", encoding="utf-8")
        token = "sk-fabricated-windows-hermes-local"

        report = self.apply_windows_hermes(module, self.home, token)

        self.assertEqual(
            report["clients"]["hermes"], {"status": "updated", "reason": "updated"}
        )
        self.assertEqual(
            local_env.read_text(encoding="utf-8"),
            f"OPENCODE_ZEN_API_KEY=keep\nOPENCODE_GO_API_KEY={token}\n",
        )
        self.assertEqual(
            legacy_env.read_text(encoding="utf-8"),
            "OPENCODE_GO_API_KEY=old-legacy\n",
        )

    def test_windows_localappdata_hermes_env_symlink_is_refused(self):
        module = self.load_receiver()
        local_dir = self.home / "AppData" / "Local" / "hermes"
        local_dir.mkdir(parents=True)
        outside = self.scratch / "outside-hermes-env"
        outside.write_bytes(b"OPENCODE_GO_API_KEY=outside-old\n")
        before = outside.read_bytes()
        try:
            os.symlink(outside, local_dir / ".env")
        except (OSError, NotImplementedError):
            self.skipTest("symlink creation unavailable")

        report = self.apply_windows_hermes(
            module, self.home, "sk-fabricated-windows-hermes-symlink"
        )

        self.assertEqual(
            report["clients"]["hermes"],
            {"status": "failed", "reason": "symlink_refused"},
        )
        self.assertEqual(outside.read_bytes(), before)

    def test_windows_hermes_falls_back_to_dot_hermes_and_skips_when_absent(self):
        module = self.load_receiver()
        legacy_env = self.make_hermes("OPENCODE_GO_API_KEY=old\n")
        token = "sk-fabricated-windows-hermes-fallback"

        report = self.apply_windows_hermes(module, self.home, token)

        self.assertEqual(
            report["clients"]["hermes"], {"status": "updated", "reason": "updated"}
        )
        self.assertEqual(
            legacy_env.read_text(encoding="utf-8"),
            f"OPENCODE_GO_API_KEY={token}\n",
        )

        with tempfile.TemporaryDirectory(prefix="ogs-empty-home-") as tmp:
            empty_home = Path(tmp)
            report = self.apply_windows_hermes(module, empty_home, token)
        self.assertEqual(
            report["clients"]["hermes"],
            {"status": "skipped", "reason": "profile_missing"},
        )

    def test_windows_hermes_home_uses_only_override_and_never_falls_back(self):
        module = self.load_receiver()
        local_dir = self.home / "AppData" / "Local" / "hermes"
        local_env = local_dir / ".env"
        local_dir.mkdir(parents=True)
        local_env.write_text("OPENCODE_GO_API_KEY=old-local\n", encoding="utf-8")
        legacy_env = self.hermes_env()
        legacy_env.parent.mkdir(parents=True)
        legacy_env.write_text("OPENCODE_GO_API_KEY=old-legacy\n", encoding="utf-8")
        token = "sk-fabricated-windows-hermes-override"

        missing = self.scratch / "missing-hermes"
        report = self.apply_windows_hermes(
            module, self.home, token, hermes_home=str(missing)
        )
        self.assertEqual(
            report["clients"]["hermes"],
            {"status": "skipped", "reason": "profile_missing"},
        )
        self.assertEqual(local_env.read_text(encoding="utf-8"), "OPENCODE_GO_API_KEY=old-local\n")
        self.assertEqual(legacy_env.read_text(encoding="utf-8"), "OPENCODE_GO_API_KEY=old-legacy\n")

        custom_dir = self.scratch / "custom-hermes"
        custom_dir.mkdir()
        custom_env = custom_dir / ".env"
        custom_env.write_text("OPENCODE_GO_API_KEY=old-custom\n", encoding="utf-8")
        report = self.apply_windows_hermes(
            module, self.home, token, hermes_home=str(custom_dir)
        )
        self.assertEqual(
            report["clients"]["hermes"], {"status": "updated", "reason": "updated"}
        )
        self.assertEqual(
            custom_env.read_text(encoding="utf-8"),
            f"OPENCODE_GO_API_KEY={token}\n",
        )
        self.assertEqual(local_env.read_text(encoding="utf-8"), "OPENCODE_GO_API_KEY=old-local\n")
        self.assertEqual(legacy_env.read_text(encoding="utf-8"), "OPENCODE_GO_API_KEY=old-legacy\n")

        report = self.apply_windows_hermes(module, self.home, token, hermes_home="")
        self.assertEqual(
            report["clients"]["hermes"], {"status": "updated", "reason": "updated"}
        )
        self.assertEqual(
            local_env.read_text(encoding="utf-8"),
            f"OPENCODE_GO_API_KEY={token}\n",
        )
        self.assertEqual(legacy_env.read_text(encoding="utf-8"), "OPENCODE_GO_API_KEY=old-legacy\n")

    def test_windows_hermes_home_unsafe_and_non_directory_fail_without_fallback(self):
        module = self.load_receiver()
        local_dir = self.home / "AppData" / "Local" / "hermes"
        local_env = local_dir / ".env"
        local_dir.mkdir(parents=True)
        local_env.write_text("OPENCODE_GO_API_KEY=old-local\n", encoding="utf-8")
        legacy_env = self.hermes_env()
        legacy_env.parent.mkdir(parents=True)
        legacy_env.write_text("OPENCODE_GO_API_KEY=old-legacy\n", encoding="utf-8")
        token = "sk-fabricated-windows-hermes-unsafe"

        file_path = self.scratch / "hermes-file"
        file_path.write_bytes(b"not a directory")
        report = self.apply_windows_hermes(
            module, self.home, token, hermes_home=str(file_path)
        )
        self.assertEqual(
            report["clients"]["hermes"],
            {"status": "failed", "reason": "not_a_directory"},
        )
        self.assertEqual(file_path.read_bytes(), b"not a directory")

        report = self.apply_windows_hermes(
            module, self.home, token, hermes_home="relative/hermes"
        )
        self.assertEqual(
            report["clients"]["hermes"],
            {"status": "failed", "reason": "symlink_refused"},
        )

        target_dir = self.scratch / "hermes-target"
        target_dir.mkdir()
        target_env = target_dir / ".env"
        target_env.write_text("OPENCODE_GO_API_KEY=old-target\n", encoding="utf-8")
        link_path = self.scratch / "hermes-link"
        try:
            os.symlink(target_dir, link_path)
        except (OSError, NotImplementedError):
            link_path = None
        if link_path is not None:
            report = self.apply_windows_hermes(
                module, self.home, token, hermes_home=str(link_path)
            )
            self.assertEqual(
                report["clients"]["hermes"],
                {"status": "failed", "reason": "symlink_refused"},
            )
            self.assertEqual(
                target_env.read_text(encoding="utf-8"),
                "OPENCODE_GO_API_KEY=old-target\n",
            )

        self.assertEqual(local_env.read_text(encoding="utf-8"), "OPENCODE_GO_API_KEY=old-local\n")
        self.assertEqual(legacy_env.read_text(encoding="utf-8"), "OPENCODE_GO_API_KEY=old-legacy\n")

    def test_posix_hermes_resolution_ignores_windows_paths_and_hermes_home(self):
        module = self.load_receiver()
        legacy_env = self.make_hermes("OPENCODE_GO_API_KEY=old-legacy\n")
        local_dir = self.home / "AppData" / "Local" / "hermes"
        local_dir.mkdir(parents=True)
        local_env = local_dir / ".env"
        local_env.write_text("OPENCODE_GO_API_KEY=old-local\n", encoding="utf-8")
        custom_dir = self.scratch / "custom-hermes"
        custom_dir.mkdir()
        custom_env = custom_dir / ".env"
        custom_env.write_text("OPENCODE_GO_API_KEY=old-custom\n", encoding="utf-8")
        token = "sk-fabricated-posix-hermes"

        with mock.patch.dict(os.environ, {"HERMES_HOME": str(custom_dir)}, clear=True):
            report = module.apply_key(token, home=self.home)

        self.assertEqual(
            report["clients"]["hermes"], {"status": "updated", "reason": "updated"}
        )
        self.assertEqual(
            legacy_env.read_text(encoding="utf-8"),
            f"OPENCODE_GO_API_KEY={token}\n",
        )
        self.assertEqual(local_env.read_text(encoding="utf-8"), "OPENCODE_GO_API_KEY=old-local\n")
        self.assertEqual(custom_env.read_text(encoding="utf-8"), "OPENCODE_GO_API_KEY=old-custom\n")

    # -- symlink safety -------------------------------------------------

    def test_symlinked_credential_file_outside_profile_is_refused(self):
        outside = self.scratch / "outside-sentinel"
        outside.write_bytes(b"OPENCODE_GO_API_KEY=sentinel-outside\n")
        outside_before = outside.read_bytes()
        self.hermes_dir().mkdir(parents=True)
        try:
            os.symlink(outside, self.hermes_env())
        except (OSError, NotImplementedError):
            self.skipTest("symlink creation unavailable")
        before = _tree_state(self.hermes_dir())

        proc = self.run_cli(b"sk-fabricated-symlink-refused\n")
        report = self.parse_report(proc, expected_exit=1)
        self.assertEqual(report["result"], "failed")
        self.assertEqual(
            report["clients"]["hermes"],
            {"status": "failed", "reason": "symlink_refused"},
        )
        self.assertEqual(outside.read_bytes(), outside_before)
        self.assertEqual(_tree_state(self.hermes_dir()), before)

    def test_symlinked_profile_directory_to_unknown_target_is_refused(self):
        target = self.scratch / "outside-profile"
        target.mkdir()
        (target / "auth.json").write_bytes(b'{"opencode-go":{"type":"api_key","key":"old"}}')
        before = _tree_state(target)
        self.pi_dir().parent.mkdir(parents=True, exist_ok=True)
        try:
            os.symlink(target, self.pi_dir())
        except (OSError, NotImplementedError):
            self.skipTest("symlink creation unavailable")
        # Parent .pi must exist because symlink target is created via parent.
        proc = self.run_cli(b"sk-fabricated-dirlink\n")
        report = self.parse_report(proc, expected_exit=1)
        self.assertEqual(
            report["clients"]["pi"],
            {"status": "failed", "reason": "symlink_refused"},
        )
        self.assertEqual(_tree_state(target), before)

    # -- Token Bar and OpenCode clients --------------------------------

    def test_only_new_client_profiles_update_without_creating_old_profiles(self):
        self.token_bar_dir().mkdir(parents=True)
        self.opencode_dir().mkdir(parents=True)
        before = _tree_state(self.home)

        token_a = "sk-fabricated-new-only-A"
        proc = self.run_cli((token_a + "\n").encode("ascii"))
        report = self.parse_report(proc, expected_exit=0)

        self.assertEqual(report["result"], "updated")
        self.assertTrue(report["ok"])
        for client in ("pi", "gentle_shell", "hermes"):
            self.assertEqual(
                report["clients"][client],
                {"status": "skipped", "reason": "profile_missing"},
            )
        for client in ("token_bar", "opencode"):
            self.assertEqual(
                report["clients"][client],
                {"status": "updated", "reason": "updated"},
            )
        self.assertEqual(
            report["clients"]["rune"],
            {"status": "skipped", "reason": "profile_missing"},
        )
        self.assertEqual(
            self.read_json(self.token_bar_credentials()),
            {"opencodeGoKey": token_a},
        )
        self.assertEqual(
            self.read_json(self.opencode_auth()),
            {"opencode-go": {"type": "api", "key": token_a}},
        )
        if os.name == "posix":
            self.assertEqual(
                stat.S_IMODE(self.token_bar_credentials().stat().st_mode), 0o600
            )
            self.assertEqual(
                stat.S_IMODE(self.opencode_auth().stat().st_mode), 0o600
            )
        for directory in (".pi", ".gentle-shell", ".hermes"):
            self.assertFalse((self.home / directory).exists())
        self.assertNotIn(token_a.encode("ascii"), proc.stdout + proc.stderr)
        self.assertNotIn(str(self.home).encode("utf-8"), proc.stdout + proc.stderr)
        self.assertEqual(set(_tree_state(self.home)) - set(before), {
            ".config/token-bar/credentials.json",
            ".local/share/opencode/auth.json",
        })

        token_b = "sk-fabricated-new-only-B"
        proc = self.run_cli((token_b + "\n").encode("ascii"))
        report = self.parse_report(proc, expected_exit=0)
        self.assertEqual(report["result"], "updated")
        self.assertEqual(
            self.read_json(self.token_bar_credentials()),
            {"opencodeGoKey": token_b},
        )
        self.assertEqual(
            self.read_json(self.opencode_auth()),
            {"opencode-go": {"type": "api", "key": token_b}},
        )
        self.assertNotIn(token_b.encode("ascii"), proc.stdout + proc.stderr)

    def test_only_new_profile_dirs_create_missing_files_but_missing_dirs_are_skipped(self):
        with tempfile.TemporaryDirectory(prefix="ogs-new-missing-") as tmp:
            home = Path(tmp)
            (home / ".config").mkdir()
            (home / ".local" / "share").mkdir(parents=True)
            before = _tree_state(home)
            proc = self.run_cli(b"sk-fabricated-no-new-profiles\n", home=home)
            report = self.parse_report(proc, expected_exit=3)
            self.assertEqual(report["result"], "no_profiles")
            for client in CLIENTS:
                self.assertEqual(
                    report["clients"][client],
                    {"status": "skipped", "reason": "profile_missing"},
                )
            self.assertEqual(_tree_state(home), before)
            self.assertFalse((home / ".config" / "token-bar").exists())
            self.assertFalse((home / ".local" / "share" / "opencode").exists())

        with tempfile.TemporaryDirectory(prefix="ogs-new-partial-") as tmp:
            home = Path(tmp)
            (home / ".config" / "token-bar").mkdir(parents=True)
            before = _tree_state(home)
            token = "sk-fabricated-only-token-bar"
            proc = self.run_cli((token + "\n").encode("ascii"), home=home)
            report = self.parse_report(proc, expected_exit=0)
            self.assertEqual(report["result"], "updated")
            self.assertEqual(
                report["clients"]["token_bar"],
                {"status": "updated", "reason": "updated"},
            )
            for client in ("pi", "gentle_shell", "hermes", "opencode"):
                self.assertEqual(
                    report["clients"][client],
                    {"status": "skipped", "reason": "profile_missing"},
                )
            self.assertEqual(
                self.read_json(home / ".config" / "token-bar" / "credentials.json"),
                {"opencodeGoKey": token},
            )
            self.assertFalse((home / ".local").exists())
            self.assertEqual(
                set(_tree_state(home)) - set(before),
                {".config/token-bar/credentials.json"},
            )
            self.assertNotIn(token.encode("ascii"), proc.stdout + proc.stderr)

    def test_new_client_corrupt_or_incompatible_json_is_refused_without_writes(self):
        cases = [
            ("token_bar", "malformed", b"{broken"),
            ("token_bar", "duplicate", b'{"opencodeGoKey":"a","opencodeGoKey":"b"}'),
            ("token_bar", "duplicate-nested", b'{"preferences":{"x":1,"x":2},"opencodeGoKey":"a"}'),
            ("token_bar", "non-object", b"[]"),
            ("token_bar", "non-string-key", b'{"opencodeGoKey":123}'),
            ("token_bar", "null-key", b'{"opencodeGoKey":null}'),
            ("token_bar", "invalid-utf8", b'{"opencodeGoKey":"\xff"}'),
            ("token_bar", "nul-byte", b'{"opencodeGoKey":"a\x00b"}'),
            ("opencode", "malformed", b"{broken"),
            ("opencode", "duplicate", b'{"opencode-go":{"type":"api","key":"a"},"opencode-go":{"type":"api","key":"b"}}'),
            ("opencode", "duplicate-nested", b'{"opencode-go":{"type":"api","key":"a","metadata":{"x":1,"x":2}}}'),
            ("opencode", "metadata-null", b'{"opencode-go":{"type":"api","key":"a","metadata":null}}'),
            ("opencode", "metadata-not-object", b'{"opencode-go":{"type":"api","key":"a","metadata":["bad"]}}'),
            ("opencode", "metadata-non-string-value", b'{"opencode-go":{"type":"api","key":"a","metadata":{"account":5}}}'),
            ("opencode", "non-object", b"[]"),
            ("opencode", "oauth-entry", b'{"opencode-go":{"type":"oauth","access":"a","refresh":"r","expires":123}}'),
            ("opencode", "pi-api-key-entry", b'{"opencode-go":{"type":"api_key","key":"old"}}'),
            ("opencode", "missing-key", b'{"opencode-go":{"type":"api"}}'),
            ("opencode", "non-string-key", b'{"opencode-go":{"type":"api","key":5}}'),
            ("opencode", "non-object-entry", b'{"opencode-go":"bad"}'),
            ("opencode", "null-entry", b'{"opencode-go":null}'),
            ("opencode", "invalid-utf8", b'{"opencode-go":{"type":"api","key":"\xff"}}'),
            ("opencode", "nul-byte", b'{"opencode-go":{"type":"api","key":"a\x00b"}}'),
        ]
        for client, name, raw in cases:
            with self.subTest(client=client, name=name), tempfile.TemporaryDirectory(
                prefix="ogs-new-mal-"
            ) as tmp:
                home = Path(tmp)
                if client == "token_bar":
                    path = self.make_token_bar(raw=raw, home=home)
                else:
                    path = self.make_opencode(raw=raw, home=home)
                before = _tree_state(path.parent)
                proc = self.run_cli(b"sk-fabricated-new-malformed\n", home=home)
                report = self.parse_report(proc, expected_exit=1)
                self.assertEqual(report["result"], "failed")
                self.assertEqual(
                    report["clients"][client],
                    {"status": "failed", "reason": "corrupt_json"},
                )
                self.assertEqual(_tree_state(path.parent), before)
                self.assertNotIn(b"sk-fabricated-new-malformed", proc.stdout + proc.stderr)

    def test_new_client_path_components_reject_symlinks_without_outside_writes(self):
        cases = (
            "token-config-dir",
            "token-leaf-dir",
            "token-file",
            "opencode-local-dir",
            "opencode-share-dir",
            "opencode-leaf-dir",
            "opencode-file",
        )
        for case in cases:
            with self.subTest(case=case), tempfile.TemporaryDirectory(
                prefix="ogs-new-link-"
            ) as tmp:
                base = Path(tmp)
                home = base / "home"
                home.mkdir()
                outside = base / "outside"
                outside.mkdir()
                client = "token_bar" if case.startswith("token") else "opencode"
                if client == "token_bar":
                    sentinel = outside / "credentials.json"
                    sentinel.write_bytes(b'{"opencodeGoKey":"outside"}')
                    target_dir = outside / "token-bar"
                    target_dir.mkdir()
                    (target_dir / "credentials.json").write_bytes(
                        b'{"opencodeGoKey":"outside"}'
                    )
                    if case == "token-config-dir":
                        link = home / ".config"
                        link_target = outside
                    elif case == "token-leaf-dir":
                        (home / ".config").mkdir()
                        link = home / ".config" / "token-bar"
                        link_target = target_dir
                    else:
                        (home / ".config" / "token-bar").mkdir(parents=True)
                        link = home / ".config" / "token-bar" / "credentials.json"
                        link_target = sentinel
                else:
                    sentinel = outside / "auth.json"
                    sentinel.write_bytes(
                        b'{"opencode-go":{"type":"api","key":"outside"}}'
                    )
                    target_dir = outside / "opencode"
                    target_dir.mkdir()
                    (target_dir / "auth.json").write_bytes(
                        b'{"opencode-go":{"type":"api","key":"outside"}}'
                    )
                    if case == "opencode-local-dir":
                        link = home / ".local"
                        link_target = outside
                    elif case == "opencode-share-dir":
                        (home / ".local").mkdir()
                        link = home / ".local" / "share"
                        link_target = outside
                    elif case == "opencode-leaf-dir":
                        (home / ".local" / "share").mkdir(parents=True)
                        link = home / ".local" / "share" / "opencode"
                        link_target = target_dir
                    else:
                        (home / ".local" / "share" / "opencode").mkdir(parents=True)
                        link = home / ".local" / "share" / "opencode" / "auth.json"
                        link_target = sentinel
                try:
                    os.symlink(link_target, link)
                except (OSError, NotImplementedError):
                    self.skipTest("symlink creation unavailable")
                home_before = _tree_state(home)
                outside_before = _tree_state(outside)
                proc = self.run_cli(b"sk-fabricated-new-link\n", home=home)
                report = self.parse_report(proc, expected_exit=1)
                self.assertEqual(report["result"], "failed")
                self.assertEqual(
                    report["clients"][client],
                    {"status": "failed", "reason": "symlink_refused"},
                )
                self.assertEqual(_tree_state(home), home_before)
                self.assertEqual(_tree_state(outside), outside_before)

    def test_new_client_non_regular_files_and_size_limits_are_refused(self):
        max_file = self.load_receiver().MAX_FILE_BYTES
        with tempfile.TemporaryDirectory(prefix="ogs-new-nonreg-") as tmp:
            home = Path(tmp)
            credentials = home / ".config" / "token-bar" / "credentials.json"
            credentials.mkdir(parents=True)
            (home / ".local" / "share" / "opencode" / "auth.json").mkdir(
                parents=True
            )
            before = _tree_state(home)
            proc = self.run_cli(b"sk-fabricated-new-nonreg\n", home=home)
            report = self.parse_report(proc, expected_exit=1)
            self.assertEqual(report["result"], "failed")
            self.assertEqual(
                report["clients"]["token_bar"],
                {"status": "failed", "reason": "not_regular_file"},
            )
            self.assertEqual(
                report["clients"]["opencode"],
                {"status": "failed", "reason": "not_regular_file"},
            )
            self.assertEqual(_tree_state(home), before)

        with tempfile.TemporaryDirectory(prefix="ogs-new-notdir-") as tmp:
            home = Path(tmp)
            (home / ".config").write_bytes(b"not a directory")
            (home / ".local").write_bytes(b"not a directory")
            before = _tree_state(home)
            proc = self.run_cli(b"sk-fabricated-new-notdir\n", home=home)
            report = self.parse_report(proc, expected_exit=1)
            self.assertEqual(report["result"], "failed")
            self.assertEqual(
                report["clients"]["token_bar"],
                {"status": "failed", "reason": "not_a_directory"},
            )
            self.assertEqual(
                report["clients"]["opencode"],
                {"status": "failed", "reason": "not_a_directory"},
            )
            self.assertEqual(_tree_state(home), before)

        for client, path_builder in (
            ("token_bar", self.token_bar_credentials),
            ("opencode", self.opencode_auth),
        ):
            with self.subTest(client=client), tempfile.TemporaryDirectory(
                prefix="ogs-new-large-"
            ) as tmp:
                home = Path(tmp)
                path = path_builder(home)
                path.parent.mkdir(parents=True)
                raw = b'{"padding":"' + (b"a" * max_file) + b'"}'
                self.assertEqual(len(raw), max_file + 14)
                path.write_bytes(raw)
                before = _tree_state(path.parent)
                proc = self.run_cli(b"sk-fabricated-new-large\n", home=home)
                report = self.parse_report(proc, expected_exit=1)
                self.assertEqual(
                    report["clients"][client],
                    {"status": "failed", "reason": "file_too_large"},
                )
                self.assertEqual(_tree_state(path.parent), before)

    # -- token input and CLI boundary ----------------------------------

    def test_invalid_tokens_are_rejected_without_echo_or_side_effects(self):
        self.make_pi({"opencode-go": {"type": "api_key", "key": "sk-old-a"}})
        self.make_gentle({"opencode-go": {"type": "api_key", "key": "sk-old-a"}})
        self.make_hermes("OPENCODE_GO_API_KEY=sk-old-a\n")
        self.make_token_bar({"opencodeGoKey": "sk-old-a"})
        self.make_opencode({"opencode-go": {"type": "api", "key": "sk-old-a"}})
        before = _tree_state(self.home)
        invalid_inputs = [
            b"",
            b"\n",
            b"sk-valid\nsk-second\n",
            b"sk-valid\n\n",
            b" sk-valid\n",
            b"sk-valid \n",
            b"sk-valid\r",
            b"sk-bad token\n",
            b"sk-bad\x00token\n",
            b'sk-"quoted"\n',
            b"sk-$ENV\n",
            b"!command\n",
            b"sk-\xc3\xa9\n",
            b"a" * 513 + b"\n",
        ]
        for payload in invalid_inputs:
            with self.subTest(payload=payload[:20]):
                proc = self.run_cli(payload)
                report = self.parse_report(proc, expected_exit=2)
                self.assertEqual(report["result"], "invalid_input")
                self.assertFalse(report["ok"])
                for client in CLIENTS:
                    self.assertEqual(
                        report["clients"][client],
                        {"status": "skipped", "reason": "not_attempted"},
                    )
                self.assertEqual(_tree_state(self.home), before)
                self.assertEqual(proc.stderr, b"")
                for fragment in (b"sk-valid", b"sk-bad", b"sk-old-a", b"command"):
                    self.assertNotIn(fragment, proc.stdout + proc.stderr)

    def test_arguments_are_rejected_and_env_key_is_not_used(self):
        auth = self.make_pi()
        proc = self.run_cli(
            b"sk-stdin-wins\n",
            args=("sk-argv-must-not-work",),
            env_extra={"OPENCODE_GO_API_KEY": "sk-env-must-not-work"},
        )
        report = self.parse_report(proc, expected_exit=2)
        self.assertEqual(report["result"], "invalid_input")
        self.assertFalse(auth.exists())
        self.assertNotIn(b"sk-argv-must-not-work", proc.stdout + proc.stderr)

        proc = self.run_cli(
            b"sk-stdin-wins\n",
            env_extra={"OPENCODE_GO_API_KEY": "sk-env-must-not-work"},
        )
        self.parse_report(proc, expected_exit=0)
        self.assertEqual(
            self.read_json(auth)["opencode-go"],
            {"type": "api_key", "key": "sk-stdin-wins"},
        )
        self.assertNotIn("sk-env-must-not-work", auth.read_text(encoding="utf-8"))

    # -- formatting and preservation -----------------------------------

    def test_hermes_preserves_unrelated_lines_no_final_newline_and_crlf_bom(self):
        auth = {"opencode-go": {"type": "api_key", "key": "sk-old"}}
        self.make_pi(auth)
        self.make_gentle(auth)
        raw = (
            b"\xef\xbb\xbf# comment\r\n"
            b"OPENCODE_ZEN_API_KEY=zen-keep\r\n"
            b"export OTHER_PROVIDER=keep-me\r\n"
            b"OPENCODE_GO_API_KEY=old-a\r\n"
            b"LAST_VAR=no-final-newline"
        )
        env_path = self.make_hermes(raw=raw)

        proc = self.run_cli(b"sk-fabricated-crlf\n")
        self.parse_report(proc, expected_exit=0)

        updated = env_path.read_bytes()
        self.assertTrue(updated.startswith(b"\xef\xbb\xbf# comment\r\n"))
        self.assertIn(b"OPENCODE_ZEN_API_KEY=zen-keep\r\n", updated)
        self.assertIn(b"export OTHER_PROVIDER=keep-me\r\n", updated)
        self.assertIn(b"OPENCODE_GO_API_KEY=sk-fabricated-crlf\r\n", updated)
        self.assertTrue(updated.endswith(b"LAST_VAR=no-final-newline"))
        self.assertNotIn(b"old-a", updated)

        # Append to an existing file whose last line has no newline.
        env_path.write_bytes(b"OTHER=keep\nLAST=no-newline")
        proc = self.run_cli(b"sk-fabricated-append\n")
        self.parse_report(proc, expected_exit=0)
        self.assertEqual(
            env_path.read_bytes(),
            b"OTHER=keep\nLAST=no-newline\nOPENCODE_GO_API_KEY=sk-fabricated-append\n",
        )

    def test_pi_preserves_unrelated_provider_entries_and_insertion_shape(self):
        auth = self.make_pi(
            {
                "first": {"type": "api_key", "key": "keep-first", "env": {"A": "B"}},
                "opencode-go": {"type": "api_key", "key": "old"},
                "oauth-provider": {
                    "type": "oauth",
                    "access": "access-keep",
                    "refresh": "refresh-keep",
                    "expires": 1234567890,
                },
            }
        )
        self.make_gentle({"opencode-go": {"type": "api_key", "key": "old"}})
        proc = self.run_cli(b"sk-fabricated-preserve-pi\n")
        self.parse_report(proc, expected_exit=0)

        data = self.read_json(auth)
        self.assertEqual(list(data.keys()), ["first", "opencode-go", "oauth-provider"])
        self.assertEqual(
            data["first"],
            {"type": "api_key", "key": "keep-first", "env": {"A": "B"}},
        )
        self.assertEqual(
            data["oauth-provider"],
            {
                "type": "oauth",
                "access": "access-keep",
                "refresh": "refresh-keep",
                "expires": 1234567890,
            },
        )
        self.assertEqual(data["opencode-go"], {"type": "api_key", "key": "sk-fabricated-preserve-pi"})

    def test_documented_callable_uses_explicit_home_and_returns_report(self):
        module = self.load_receiver()
        decoy_temp = tempfile.TemporaryDirectory(prefix="ogs-decoy-")
        self.addCleanup(decoy_temp.cleanup)
        decoy = Path(decoy_temp.name)
        (decoy / ".hermes").mkdir()
        decoy_before = _tree_state(decoy)
        auth = self.make_pi()
        self.make_gentle()
        self.make_hermes()
        token_bar = self.make_token_bar({"opencodeGoKey": "sk-old-callable"})
        opencode = self.make_opencode(
            {"opencode-go": {"type": "api", "key": "sk-old-callable"}}
        )

        with mock.patch.dict(
            os.environ, {"HOME": str(decoy), "USERPROFILE": str(decoy)}, clear=False
        ):
            result = module.apply_key("sk-fabricated-callable", home=self.home)

        self.assertEqual(
            set(result), {"schema", "ok", "result", "exit_code", "clients"}
        )
        self.assertEqual(result["exit_code"], 0)
        self.assertEqual(result["result"], "updated")
        self.assertEqual(
            self.read_json(auth)["opencode-go"],
            {"type": "api_key", "key": "sk-fabricated-callable"},
        )
        self.assertEqual(
            self.read_json(token_bar), {"opencodeGoKey": "sk-fabricated-callable"}
        )
        self.assertEqual(
            self.read_json(opencode)["opencode-go"],
            {"type": "api", "key": "sk-fabricated-callable"},
        )
        self.assertEqual(_tree_state(decoy), decoy_before)

        with mock.patch.dict(
            os.environ, {"HOME": str(decoy), "USERPROFILE": str(decoy)}, clear=False
        ):
            invalid = module.apply_key("bad token", home=self.home)
        self.assertEqual(invalid["result"], "invalid_input")
        self.assertEqual(invalid["exit_code"], 2)
        self.assertEqual(_tree_state(decoy), decoy_before)

        with mock.patch.dict(
            os.environ, {"HOME": str(self.home), "USERPROFILE": str(self.home)}, clear=False
        ):
            default_result = module.apply_key("sk-fabricated-default-home")
        self.assertEqual(default_result["exit_code"], 0)
        self.assertEqual(
            self.read_json(auth)["opencode-go"],
            {"type": "api_key", "key": "sk-fabricated-default-home"},
        )


if __name__ == "__main__":
    unittest.main()
