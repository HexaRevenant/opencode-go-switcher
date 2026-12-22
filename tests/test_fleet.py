"""Behavior tests for the fixed fleet inventory and SSH dispatch API.

Every test uses disposable synthetic homes, fabricated tokens, a mocked local
address, and a fake ``ssh`` executable. No test reads or writes a real user
profile or contacts a real host.
"""

import base64
import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parent.parent
FLEET = ROOT / "fleet.py"
RECEIVER = ROOT / "receiver.py"
SCHEMA = "opencode-go-switcher.fleet.v3"
CLIENTS = ("pi", "gentle_shell", "hermes", "token_bar", "opencode", "rune")
ALL_IDS = (
    "hexatron",
    "windows",
    "mac-mini",
    "legion",
    "unnamed",
    "macbook-neo",
)

FAKE_SSH = r'''#!__PYTHON__
import base64
import json
import os
import subprocess
import sys
import time

config_path = os.environ["FAKE_SSH_CONFIG"]
log_path = os.environ["FAKE_SSH_LOG"]
with open(config_path, "r", encoding="utf-8") as handle:
    config = json.load(handle)

args = sys.argv[1:]
options = []
user = None
index = 0
while index < len(args):
    arg = args[index]
    if arg == "-T":
        options.append(arg)
        index += 1
    elif arg == "-o":
        options.extend([arg, args[index + 1]])
        index += 2
    elif arg == "-l":
        user = args[index + 1]
        options.extend([arg, user])
        index += 2
    else:
        break
destination = args[index]
remote_command = " ".join(args[index + 1:])
stdin_data = sys.stdin.buffer.read()
first_line = stdin_data.split(b"\n", 1)[0] if stdin_data else b""
token = first_line.decode("ascii", "replace") if stdin_data else ""
kind = "preflight" if not stdin_data else "dispatch"
host_key_alias = None
for pos, value in enumerate(options):
    if value == "-o" and pos + 1 < len(options):
        option = options[pos + 1]
        if option.startswith("HostKeyAlias="):
            host_key_alias = option.split("=", 1)[1]
entry = {
    "args": args,
    "options": options,
    "user": user,
    "destination": destination,
    "remote_command": remote_command,
    "kind": kind,
    "host_key_alias": host_key_alias,
    "stdin_b64": base64.b64encode(stdin_data).decode("ascii"),
    "token_in_argv": bool(token) and any(token in arg for arg in args),
    "token_in_env": bool(token) and any(token in value for value in os.environ.values()),
}
with open(log_path, "a", encoding="utf-8") as handle:
    handle.write(json.dumps(entry) + "\n")

homes = config.get("homes", {})
if destination not in homes:
    sys.exit(255)
actions = config.get("actions", {}).get(destination, {})
action = actions.get(kind, {"mode": "run"})
mode = action.get("mode", "run")
if mode == "sleep":
    time.sleep(float(action.get("seconds", 0.5)))
    mode = "reply"
if mode == "run":
    command = remote_command
    if command.startswith("py -3 "):
        command = sys.executable + command[len("py -3"):]
    env = dict(os.environ)
    env["HOME"] = homes[destination]
    env["USERPROFILE"] = homes[destination]
    completed = subprocess.run(
        ["sh", "-c", command],
        input=stdin_data,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
        timeout=10,
        check=False,
    )
    sys.stdout.buffer.write(completed.stdout)
    sys.stdout.buffer.flush()
    sys.stderr.buffer.write(completed.stderr)
    sys.stderr.buffer.flush()
    sys.exit(completed.returncode)
stdout = action.get("stdout", "").replace("{token}", token).encode("utf-8")
stderr = action.get("stderr", "").replace("{token}", token).encode("utf-8")
sys.stdout.buffer.write(stdout)
sys.stdout.buffer.flush()
sys.stderr.buffer.write(stderr)
sys.stderr.buffer.flush()
sys.exit(int(action.get("exit", 255)))
'''


class FleetTest(unittest.TestCase):
    def setUp(self):
        self._temp = tempfile.TemporaryDirectory(prefix="ogs-fleet-")
        self.base = Path(self._temp.name)
        self.process_home = self.base / "process-home"
        self.process_home.mkdir()
        self.scratch = self.base / "tmp"
        self.scratch.mkdir()
        self.fakebin = self.base / "bin"
        self.fakebin.mkdir()
        self.log_path = self.base / "ssh-log.jsonl"
        self.config_path = self.base / "fake-ssh.json"
        self.hosts = {}
        for address, slug in (
            ("192.168.1.31", "hexatron"),
            ("192.168.1.42", "windows"),
            ("192.168.1.17", "mac-mini"),
            ("192.168.1.149", "legion-remote"),
            ("192.168.1.77", "unnamed"),
            ("192.168.1.97", "macbook-neo"),
        ):
            home = self.base / "hosts" / slug
            home.mkdir(parents=True, exist_ok=True)
            self.hosts[address] = home
        self.local_home = self.base / "home-legion-local"
        self.local_home.mkdir()
        self.config = {
            "homes": {address: str(home) for address, home in self.hosts.items()},
            "actions": {},
        }
        self.save_config()
        ssh = self.fakebin / "ssh"
        ssh.write_text(FAKE_SSH.replace("__PYTHON__", sys.executable), encoding="utf-8")
        ssh.chmod(0o755)
        self._env = mock.patch.dict(
            os.environ,
            {
                "HOME": str(self.process_home),
                "USERPROFILE": str(self.process_home),
                "XDG_CONFIG_HOME": str(self.scratch / "xdg-config"),
                "XDG_STATE_HOME": str(self.scratch / "xdg-state"),
                "XDG_DATA_HOME": str(self.scratch / "xdg-data"),
                "XDG_RUNTIME_DIR": str(self.scratch / "xdg-runtime"),
                "TMPDIR": str(self.scratch),
                "TMP": str(self.scratch),
                "TEMP": str(self.scratch),
                "PATH": str(self.fakebin) + os.pathsep + os.environ.get("PATH", ""),
                "FAKE_SSH_CONFIG": str(self.config_path),
                "FAKE_SSH_LOG": str(self.log_path),
                "LC_ALL": "C",
                "TZ": "UTC",
            },
            clear=False,
        )
        self._env.start()

    def tearDown(self):
        self._env.stop()
        self._temp.cleanup()

    # -- helpers ---------------------------------------------------------

    def save_config(self):
        self.config_path.write_text(json.dumps(self.config), encoding="utf-8")

    def set_action(self, address, kind, action):
        self.config["actions"].setdefault(address, {})[kind] = action
        self.save_config()

    def load_fleet(self):
        self.assertTrue(FLEET.is_file(), "fleet.py is not implemented yet")
        spec = importlib.util.spec_from_file_location("fleet_under_test", FLEET)
        self.assertIsNotNone(spec)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def ssh_calls(self):
        if not self.log_path.exists():
            return []
        calls = []
        for line in self.log_path.read_text(encoding="utf-8").splitlines():
            entry = json.loads(line)
            entry["stdin"] = base64.b64decode(entry.pop("stdin_b64"))
            calls.append(entry)
        return calls

    def call_dispatch(self, fleet, *args, **kwargs):
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            report = fleet.dispatch(*args, **kwargs)
        return report, stdout.getvalue(), stderr.getvalue()

    def assert_report_shape(self, report):
        self.assertEqual(
            set(report), {"schema", "ok", "result", "exit_code", "devices"}
        )
        self.assertEqual(report["schema"], SCHEMA)
        self.assertEqual(report["ok"], report["result"] == "updated")
        expected_exit = {
            "updated": 0,
            "failed": 1,
            "invalid_input": 2,
            "no_profiles": 3,
            "partial": 4,
        }
        self.assertIn(report["result"], expected_exit)
        self.assertEqual(report["exit_code"], expected_exit[report["result"]])
        json.dumps(report)
        for device in report["devices"]:
            self.assertEqual(
                set(device),
                {
                    "id",
                    "label",
                    "address",
                    "transport",
                    "ok",
                    "result",
                    "reason",
                    "clients",
                },
            )
            self.assertEqual(list(device["clients"]), list(CLIENTS))
            for client in device["clients"].values():
                self.assertEqual(set(client), {"status", "reason"})
                self.assertIn(
                    client["status"], ("updated", "skipped", "failed")
                )
            self.assertEqual(device["ok"], device["result"] == "updated")
        return report

    def make_profiles(
        self,
        home,
        pi=True,
        gentle=True,
        hermes=True,
        token_bar=True,
        opencode=True,
        old="sk-fabricated-old",
    ):
        home = Path(home)
        if pi:
            path = home / ".pi" / "agent" / "auth.json"
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(
                json.dumps(
                    {
                        "anthropic": {"type": "api_key", "key": "sk-keep-me"},
                        "opencode-go": {"type": "api_key", "key": old},
                    }
                ),
                encoding="utf-8",
            )
        if gentle:
            path = home / ".gentle-shell" / "agent" / "auth.json"
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(
                json.dumps(
                    {
                        "openai": {"type": "api_key", "key": "sk-keep-gentle"},
                        "opencode-go": {"type": "api_key", "key": old},
                    }
                ),
                encoding="utf-8",
            )
        if hermes:
            path = home / ".hermes" / ".env"
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(
                f"OPENCODE_ZEN_API_KEY=zen-keep\nOPENCODE_GO_API_KEY={old}\n"
                "UNRELATED=keep\n",
                encoding="utf-8",
            )
        if token_bar:
            path = home / ".config" / "token-bar" / "credentials.json"
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(
                json.dumps(
                    {
                        "theme": "dark",
                        "preferences": {"nested": True},
                        "opencodeGoKey": old,
                    },
                    indent=2,
                ),
                encoding="utf-8",
            )
        if opencode:
            path = home / ".local" / "share" / "opencode" / "auth.json"
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(
                json.dumps(
                    {
                        "anthropic": {
                            "type": "api",
                            "key": "sk-keep-opencode",
                        },
                        "opencode-go": {
                            "type": "api",
                            "key": old,
                            "metadata": {"account": "shared"},
                        },
                    },
                    indent=2,
                ),
                encoding="utf-8",
            )
        return home

    def read_pi_key(self, home):
        data = json.loads(
            (Path(home) / ".pi" / "agent" / "auth.json").read_text(encoding="utf-8")
        )
        return data

    def read_gentle_key(self, home):
        data = json.loads(
            (Path(home) / ".gentle-shell" / "agent" / "auth.json").read_text(
                encoding="utf-8"
            )
        )
        return data

    def read_hermes_env(self, home):
        return (Path(home) / ".hermes" / ".env").read_text(encoding="utf-8")

    def read_token_bar_key(self, home):
        return json.loads(
            (Path(home) / ".config" / "token-bar" / "credentials.json").read_text(
                encoding="utf-8"
            )
        )

    def read_opencode_auth(self, home):
        return json.loads(
            (Path(home) / ".local" / "share" / "opencode" / "auth.json").read_text(
                encoding="utf-8"
            )
        )

    def assert_new_clients(self, home, token):
        token_bar = self.read_token_bar_key(home)
        self.assertEqual(
            list(token_bar), ["theme", "preferences", "opencodeGoKey"]
        )
        self.assertEqual(token_bar["theme"], "dark")
        self.assertEqual(token_bar["preferences"], {"nested": True})
        self.assertEqual(token_bar["opencodeGoKey"], token)
        opencode = self.read_opencode_auth(home)
        self.assertEqual(
            list(opencode), ["anthropic", "opencode-go"]
        )
        self.assertEqual(
            opencode["anthropic"],
            {"type": "api", "key": "sk-keep-opencode"},
        )
        self.assertEqual(
            opencode["opencode-go"],
            {
                "type": "api",
                "key": token,
                "metadata": {"account": "shared"},
            },
        )

    def tree_snapshot(self, root):
        state = {}
        root = Path(root)
        if not root.exists():
            return state
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            for name in dirnames + filenames:
                path = Path(dirpath) / name
                rel = str(path.relative_to(root))
                info = os.lstat(path)
                if stat.S_ISLNK(info.st_mode):
                    state[rel] = ("link", os.readlink(path))
                elif stat.S_ISDIR(info.st_mode):
                    state[rel] = ("dir",)
                else:
                    state[rel] = ("file", path.read_bytes())
        return state

    # -- fixed inventory and selection ----------------------------------

    def test_inventory_lists_six_fixed_logical_devices_as_assumptions(self):
        fleet = self.load_fleet()
        self.assertEqual(
            fleet.list_devices(),
            [
                {
                    "id": "hexatron",
                    "label": "Hexatron",
                    "addresses": ["192.168.1.31"],
                    "platform": "posix",
                    "local_controller": False,
                    "identity_source": "assumption",
                },
                {
                    "id": "windows",
                    "label": "Windows",
                    "addresses": ["192.168.1.42"],
                    "platform": "windows",
                    "local_controller": False,
                    "identity_source": "assumption",
                },
                {
                    "id": "mac-mini",
                    "label": "Mac mini",
                    "addresses": ["192.168.1.17"],
                    "platform": "posix",
                    "local_controller": False,
                    "identity_source": "assumption",
                },
                {
                    "id": "legion",
                    "label": "Legion",
                    "addresses": ["192.168.1.149"],
                    "platform": "posix",
                    "local_controller": True,
                    "identity_source": "assumption",
                },
                {
                    "id": "unnamed",
                    "label": "Windows (.77)",
                    "addresses": ["192.168.1.77"],
                    "platform": "windows",
                    "local_controller": False,
                    "identity_source": "assumption",
                },
                {
                    "id": "macbook-neo",
                    "label": "MacBook Neo",
                    "addresses": ["192.168.1.97"],
                    "platform": "posix",
                    "local_controller": False,
                    "identity_source": "assumption",
                },
            ],
        )
        devices = fleet.list_devices()
        self.assertNotIn("192.168.1.60", json.dumps(devices))
        devices[0]["addresses"].append("10.0.0.1")
        devices[0]["label"] = "tampered"
        self.assertEqual(fleet.list_devices()[0]["addresses"], ["192.168.1.31"])
        self.assertEqual(fleet.list_devices()[0]["label"], "Hexatron")

    def test_selection_normalizes_all_subsets_and_duplicate_aliases(self):
        fleet = self.load_fleet()
        self.assertEqual(fleet.normalize_selection(None), ALL_IDS)
        self.assertEqual(fleet.normalize_selection("all"), ALL_IDS)
        self.assertEqual(
            fleet.normalize_selection(["legion", "hexatron"]),
            ("hexatron", "legion"),
        )
        self.assertEqual(
            fleet.normalize_selection(
                [
                    "192.168.1.77",
                    "unnamed",
                    "unnamed",
                    "windows",
                    "192.168.1.42",
                    "192.168.1.97",
                    "macbook-neo",
                ]
            ),
            ("windows", "unnamed", "macbook-neo"),
        )
        self.assertEqual(
            fleet.normalize_selection("192.168.1.17"), ("mac-mini",)
        )
        self.assertEqual(fleet.normalize_selection("192.168.1.77"), ("unnamed",))
        self.assertEqual(
            fleet.normalize_selection("192.168.1.97"), ("macbook-neo",)
        )

    def test_selection_rejects_unknown_hosts_empty_and_duplicate_override_conflicts(self):
        fleet = self.load_fleet()
        self.make_profiles(self.hosts["192.168.1.31"])
        hex_before = self.tree_snapshot(self.hosts["192.168.1.31"])
        before = self.tree_snapshot(self.process_home)
        invalid_selections = [
            [],
            ["10.0.0.9"],
            ["-oProxyCommand=id"],
            ["192.168.1.31 "],
            [{"id": "hexatron"}],
            "evil.example",
            b"hexatron",
            "192.168.1.60",
            ["192.168.1.60"],
            ["hexatron", "192.168.1.60"],
        ]
        for selection in invalid_selections:
            with self.subTest(selection=selection):
                report, out, err = self.call_dispatch(
                    fleet,
                    "sk-fabricated-valid",
                    selection=selection,
                    local_addresses=(),
                )
                self.assert_report_shape(report)
                self.assertEqual(report["result"], "invalid_input")
                self.assertEqual(report["devices"], [])
                self.assertEqual((out, err), ("", ""))
                self.assertNotIn("10.0.0.9", json.dumps(report))
                self.assertNotIn("ProxyCommand", json.dumps(report))
                self.assertNotIn("192.168.1.60", json.dumps(report))
        self.assertEqual(self.ssh_calls(), [])
        self.assertEqual(self.tree_snapshot(self.process_home), before)
        self.assertEqual(self.tree_snapshot(self.hosts["192.168.1.31"]), hex_before)

        invalid_usernames = [
            {"10.0.0.9": "alice"},
            {"hexatron": "alice -oProxyCommand=id"},
            {"hexatron": "-oProxyCommand"},
            {"hexatron": "bad\nuser"},
            {"hexatron": ""},
            {"hexatron": "a" * 65},
            {"hexatron": "alice", "192.168.1.31": "bob"},
            {"192.168.1.60": "alice"},
            {"unnamed": "alice", "192.168.1.60": "bob"},
        ]
        for usernames in invalid_usernames:
            with self.subTest(usernames=usernames):
                report, out, err = self.call_dispatch(
                    fleet,
                    "sk-fabricated-valid",
                    selection=["hexatron"],
                    usernames=usernames,
                    local_addresses=(),
                )
                self.assertEqual(report["result"], "invalid_input")
                self.assertEqual(report["devices"], [])
        self.assertEqual(self.ssh_calls(), [])
        self.assertEqual(self.tree_snapshot(self.hosts["192.168.1.31"]), hex_before)

    def test_invalid_tokens_are_rejected_before_any_side_effect(self):
        fleet = self.load_fleet()
        self.make_profiles(self.hosts["192.168.1.31"])
        before_remote = self.tree_snapshot(self.hosts["192.168.1.31"])
        before_local = self.tree_snapshot(self.local_home)
        before_process = self.tree_snapshot(self.process_home)
        invalid_tokens = [
            None,
            123,
            "",
            "bad token",
            "sk-valid\nsk-second",
            "sk-valid\n",
            " sk-valid",
            "sk-valid$",
            "sk-" + "a" * 520,
            "sk-\u00e9",
        ]
        for token in invalid_tokens:
            with self.subTest(token=repr(token)[:30]):
                report, out, err = self.call_dispatch(
                    fleet,
                    token,
                    selection=["hexatron", "legion", "unnamed"],
                    local_home=self.local_home,
                    local_addresses=("192.168.1.149",),
                )
                self.assert_report_shape(report)
                self.assertEqual(report["result"], "invalid_input")
                self.assertEqual(report["devices"], [])
                self.assertEqual((out, err), ("", ""))
                serialized = json.dumps(report)
                for fragment in ("sk-valid", "bad token", "sk-"):
                    if isinstance(token, str) and token:
                        self.assertNotIn(token, serialized)
        self.assertEqual(self.ssh_calls(), [])
        self.assertEqual(self.tree_snapshot(self.hosts["192.168.1.31"]), before_remote)
        self.assertEqual(self.tree_snapshot(self.local_home), before_local)
        self.assertEqual(self.tree_snapshot(self.process_home), before_process)

    # -- dispatch happy path and isolation ------------------------------

    def test_dispatch_default_selection_updates_all_six_devices_safely(self):
        fleet = self.load_fleet()
        token = "sk-fabricated-new-B"
        self.make_profiles(self.local_home, old="sk-fabricated-legion-old")
        self.make_profiles(self.hosts["192.168.1.149"], old="sk-fabricated-legion-old")
        for address in (
            "192.168.1.31",
            "192.168.1.42",
            "192.168.1.17",
            "192.168.1.77",
            "192.168.1.97",
        ):
            self.make_profiles(self.hosts[address])
        untouched_before = self.tree_snapshot(self.hosts["192.168.1.149"])

        report, out, err = self.call_dispatch(
            fleet,
            token,
            usernames={
                "hexatron": "alice",
                "192.168.1.31": "alice",
                "192.168.1.42": "bob",
                "192.168.1.77": "carol",
                "macbook-neo": "dave",
            },
            local_home=self.local_home,
            local_addresses=("192.168.1.149",),
        )
        self.assert_report_shape(report)
        self.assertEqual((out, err), ("", ""))
        self.assertEqual(report["result"], "partial")
        self.assertEqual(report["exit_code"], 4)
        self.assertFalse(report["ok"])
        self.assertEqual(len(report["devices"]), 6)
        self.assertEqual(
            [d["id"] for d in report["devices"]],
            list(ALL_IDS),
        )
        for device in report["devices"]:
            self.assertEqual(device["result"], "partial")
            self.assertEqual(device["reason"], "client_skipped")
            self.assertEqual(
                device["transport"],
                "local" if device["id"] == "legion" else "ssh",
            )
            for name, client in device["clients"].items():
                expected = (
                    {"status": "skipped", "reason": "profile_missing"}
                    if name == "rune"
                    else {"status": "updated", "reason": "updated"}
                )
                self.assertEqual(client, expected)
        self.assertEqual(report["devices"][4]["label"], "Windows (.77)")
        self.assertEqual(report["devices"][4]["address"], "192.168.1.77")
        self.assertEqual(report["devices"][5]["id"], "macbook-neo")
        self.assertEqual(report["devices"][5]["label"], "MacBook Neo")
        self.assertEqual(report["devices"][5]["address"], "192.168.1.97")
        self.assertEqual(
            self.read_pi_key(self.local_home)["opencode-go"],
            {"type": "api_key", "key": token},
        )
        self.assertEqual(
            self.read_gentle_key(self.local_home)["opencode-go"],
            {"type": "api_key", "key": token},
        )
        self.assertIn(
            f"OPENCODE_GO_API_KEY={token}\n",
            self.read_hermes_env(self.local_home),
        )
        self.assert_new_clients(self.local_home, token)

        for address in (
            "192.168.1.31",
            "192.168.1.42",
            "192.168.1.17",
            "192.168.1.77",
            "192.168.1.97",
        ):
            home = self.hosts[address]
            self.assertEqual(
                self.read_pi_key(home)["opencode-go"],
                {"type": "api_key", "key": token},
            )
            self.assertEqual(
                self.read_pi_key(home)["anthropic"],
                {"type": "api_key", "key": "sk-keep-me"},
            )
            self.assertEqual(
                self.read_gentle_key(home)["opencode-go"],
                {"type": "api_key", "key": token},
            )
            self.assertEqual(
                self.read_gentle_key(home)["openai"],
                {"type": "api_key", "key": "sk-keep-gentle"},
            )
            env_text = self.read_hermes_env(home)
            self.assertIn(f"OPENCODE_GO_API_KEY={token}\n", env_text)
            self.assertIn("OPENCODE_ZEN_API_KEY=zen-keep\n", env_text)
            self.assertIn("UNRELATED=keep\n", env_text)
            self.assert_new_clients(home, token)
        self.assertEqual(
            self.tree_snapshot(self.hosts["192.168.1.149"]), untouched_before
        )

        calls = self.ssh_calls()
        self.assertEqual(
            [call["kind"] for call in calls],
            ["dispatch"] * 5,
        )
        self.assertEqual(
            [call["destination"] for call in calls],
            [
                "192.168.1.31",
                "192.168.1.42",
                "192.168.1.17",
                "192.168.1.77",
                "192.168.1.97",
            ],
        )
        self.assertEqual(
            [call["user"] for call in calls],
            ["alice", "bob", None, "carol", "dave"],
        )
        for call in calls:
            self.assertIn("-T", call["options"])
            for option in (
                "BatchMode=yes",
                "StrictHostKeyChecking=yes",
                "ForwardAgent=no",
                "ForwardX11=no",
                "ClearAllForwardings=yes",
                "ConnectTimeout=10",
                "ServerAliveInterval=10",
                "ServerAliveCountMax=2",
                "NumberOfPasswordPrompts=0",
            ):
                self.assertIn(option, call["options"])
            self.assertIsNone(call["host_key_alias"])
            self.assertFalse(any("HostKeyAlias" in arg for arg in call["args"]))
            self.assertFalse(call["token_in_argv"])
            self.assertFalse(call["token_in_env"])
            self.assertEqual(call["stdin"].count(token.encode()), 1)
            first_line, sep, source = call["stdin"].partition(b"\n")
            self.assertEqual(sep, b"\n")
            self.assertEqual(first_line, token.encode("ascii"))
            self.assertEqual(source, RECEIVER.read_bytes())
        posix = [
            calls[0]["remote_command"],
            calls[2]["remote_command"],
            calls[4]["remote_command"],
        ]
        for command in posix:
            self.assertTrue(command.startswith("python3 -B -I -c '"))
            self.assertNotIn(token, command)
        windows = [calls[1]["remote_command"], calls[3]["remote_command"]]
        for command in windows:
            self.assertTrue(command.startswith('py -3 -B -I -c "'))
            self.assertNotIn(token, command)
        self.assertEqual(len(set(posix)), 1)
        self.assertEqual(len(set(windows)), 1)
        self.assertNotEqual(posix[0], windows[0])

    def test_windows_77_and_macbook_neo_97_select_individually_and_together(self):
        fleet = self.load_fleet()
        token_77 = "sk-fabricated-77"
        token_97 = "sk-fabricated-97"
        token_both = "sk-fabricated-both"
        homes = {
            "192.168.1.31": self.hosts["192.168.1.31"],
            "192.168.1.42": self.hosts["192.168.1.42"],
            "192.168.1.17": self.hosts["192.168.1.17"],
            "192.168.1.149": self.hosts["192.168.1.149"],
            "192.168.1.77": self.hosts["192.168.1.77"],
            "192.168.1.97": self.hosts["192.168.1.97"],
        }
        for home in list(homes.values()) + [self.local_home]:
            self.make_profiles(home, old="sk-fabricated-other")
        other_before = {
            key: self.tree_snapshot(homes[key])
            for key in (
                "192.168.1.31",
                "192.168.1.42",
                "192.168.1.17",
                "192.168.1.149",
            )
        }
        other_before["local"] = self.tree_snapshot(self.local_home)

        def assert_clients(home, token):
            self.assertEqual(
                self.read_pi_key(home)["opencode-go"]["key"], token
            )
            self.assertEqual(
                self.read_gentle_key(home)["opencode-go"]["key"], token
            )
            self.assertIn(
                f"OPENCODE_GO_API_KEY={token}\n", self.read_hermes_env(home)
            )
            self.assert_new_clients(home, token)

        def assert_other_devices_untouched():
            for key, snapshot in other_before.items():
                path = self.local_home if key == "local" else homes[key]
                self.assertEqual(self.tree_snapshot(path), snapshot)

        report, out, err = self.call_dispatch(
            fleet,
            token_77,
            selection=["192.168.1.77"],
            usernames={"unnamed": "carol"},
            local_home=self.local_home,
            local_addresses=("192.168.1.149",),
        )
        self.assert_report_shape(report)
        self.assertEqual((out, err), ("", ""))
        self.assertEqual(report["result"], "partial")
        self.assertEqual(len(report["devices"]), 1)
        device = report["devices"][0]
        self.assertEqual(device["id"], "unnamed")
        self.assertEqual(device["label"], "Windows (.77)")
        self.assertEqual(device["address"], "192.168.1.77")
        self.assertEqual(device["result"], "partial")
        self.assertEqual(device["reason"], "client_skipped")
        self.assertEqual(
            device["clients"]["rune"],
            {"status": "skipped", "reason": "profile_missing"},
        )
        for name in ("pi", "gentle_shell", "hermes", "token_bar", "opencode"):
            self.assertEqual(
                device["clients"][name],
                {"status": "updated", "reason": "updated"},
            )
        assert_clients(homes["192.168.1.77"], token_77)
        assert_other_devices_untouched()
        calls = self.ssh_calls()
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0]["destination"], "192.168.1.77")
        self.assertEqual(calls[0]["user"], "carol")
        self.assertTrue(
            calls[0]["remote_command"].startswith('py -3 -B -I -c "')
        )

        report, out, err = self.call_dispatch(
            fleet,
            token_97,
            selection=["192.168.1.97"],
            usernames={"macbook-neo": "dave"},
            local_home=self.local_home,
            local_addresses=("192.168.1.149",),
        )
        self.assert_report_shape(report)
        self.assertEqual((out, err), ("", ""))
        self.assertEqual(report["result"], "partial")
        self.assertEqual(len(report["devices"]), 1)
        device = report["devices"][0]
        self.assertEqual(device["id"], "macbook-neo")
        self.assertEqual(device["label"], "MacBook Neo")
        self.assertEqual(device["address"], "192.168.1.97")
        self.assertEqual(device["result"], "partial")
        self.assertEqual(device["reason"], "client_skipped")
        self.assertEqual(
            device["clients"]["rune"],
            {"status": "skipped", "reason": "profile_missing"},
        )
        for name in ("pi", "gentle_shell", "hermes", "token_bar", "opencode"):
            self.assertEqual(
                device["clients"][name],
                {"status": "updated", "reason": "updated"},
            )
        assert_clients(homes["192.168.1.97"], token_97)
        self.assertEqual(
            self.read_pi_key(homes["192.168.1.77"])["opencode-go"]["key"],
            token_77,
        )
        assert_other_devices_untouched()
        calls = self.ssh_calls()
        self.assertEqual(len(calls), 2)
        self.assertEqual(calls[1]["destination"], "192.168.1.97")
        self.assertEqual(calls[1]["user"], "dave")
        self.assertTrue(
            calls[1]["remote_command"].startswith("python3 -B -I -c '")
        )

        report, out, err = self.call_dispatch(
            fleet,
            token_both,
            selection=["192.168.1.77", "macbook-neo"],
            usernames={"unnamed": "carol", "macbook-neo": "dave"},
            local_home=self.local_home,
            local_addresses=("192.168.1.149",),
        )
        self.assert_report_shape(report)
        self.assertEqual((out, err), ("", ""))
        self.assertEqual(report["result"], "partial")
        self.assertEqual(
            [d["id"] for d in report["devices"]],
            ["unnamed", "macbook-neo"],
        )
        self.assertEqual(
            [d["address"] for d in report["devices"]],
            ["192.168.1.77", "192.168.1.97"],
        )
        assert_clients(homes["192.168.1.77"], token_both)
        assert_clients(homes["192.168.1.97"], token_both)
        assert_other_devices_untouched()
        calls = self.ssh_calls()
        self.assertEqual(len(calls), 4)
        self.assertEqual(
            [(c["destination"], c["user"]) for c in calls[2:]],
            [("192.168.1.77", "carol"), ("192.168.1.97", "dave")],
        )
        self.assertTrue(
            calls[2]["remote_command"].startswith('py -3 -B -I -c "')
        )
        self.assertTrue(
            calls[3]["remote_command"].startswith("python3 -B -I -c '")
        )
        for call in calls:
            self.assertEqual(call["kind"], "dispatch")
            self.assertIsNone(call["host_key_alias"])
            self.assertFalse(any("HostKeyAlias" in arg for arg in call["args"]))
            self.assertNotIn("192.168.1.60", call["args"])

    def test_subset_toggle_and_duplicate_selection_dispatch_once(self):
        fleet = self.load_fleet()
        token_a = "sk-fabricated-token-A"
        token_b = "sk-fabricated-token-B"
        for address in ("192.168.1.31", "192.168.1.42", "192.168.1.17"):
            self.make_profiles(self.hosts[address], old="sk-fabricated-old")

        report, _, _ = self.call_dispatch(
            fleet,
            token_a,
            selection=["hexatron", "192.168.1.31", "hexatron"],
            local_addresses=(),
        )
        self.assertEqual(report["result"], "partial")
        self.assertEqual([d["id"] for d in report["devices"]], ["hexatron"])
        self.assertEqual(len(self.ssh_calls()), 1)
        self.assertEqual(len([c for c in self.ssh_calls() if c["kind"] == "dispatch"]), 1)
        self.assertEqual(
            self.read_pi_key(self.hosts["192.168.1.31"])["opencode-go"]["key"],
            token_a,
        )
        self.assertEqual(
            self.read_pi_key(self.hosts["192.168.1.42"])["opencode-go"]["key"],
            "sk-fabricated-old",
        )
        self.assertEqual(
            self.read_pi_key(self.hosts["192.168.1.17"])["opencode-go"]["key"],
            "sk-fabricated-old",
        )

        report, _, _ = self.call_dispatch(
            fleet,
            token_b,
            selection=["windows", "192.168.1.42"],
            local_addresses=(),
        )
        self.assertEqual(report["result"], "partial")
        self.assertEqual([d["id"] for d in report["devices"]], ["windows"])
        self.assertEqual(
            self.read_pi_key(self.hosts["192.168.1.42"])["opencode-go"]["key"],
            token_b,
        )
        self.assertEqual(
            self.read_pi_key(self.hosts["192.168.1.31"])["opencode-go"]["key"],
            token_a,
        )
        self.assertEqual(
            self.read_pi_key(self.hosts["192.168.1.17"])["opencode-go"]["key"],
            "sk-fabricated-old",
        )

        report, _, _ = self.call_dispatch(
            fleet,
            token_a,
            selection="192.168.1.42",
            local_addresses=(),
        )
        self.assertEqual(report["result"], "partial")
        self.assertEqual(
            self.read_pi_key(self.hosts["192.168.1.42"])["opencode-go"]["key"],
            token_a,
        )
        self.assertEqual(len(self.ssh_calls()), 3)

    def test_legion_applies_locally_only_when_149_is_a_local_address(self):
        fleet = self.load_fleet()
        token_a = "sk-fabricated-local-A"
        token_b = "sk-fabricated-local-B"
        self.make_profiles(self.local_home, old="sk-fabricated-old")
        process_before = self.tree_snapshot(self.process_home)
        remote_before = self.tree_snapshot(self.hosts["192.168.1.149"])

        report, out, err = self.call_dispatch(
            fleet,
            token_a,
            selection=["legion", "192.168.1.149"],
            local_home=self.local_home,
            local_addresses=("192.168.1.149",),
        )
        self.assert_report_shape(report)
        self.assertEqual((out, err), ("", ""))
        self.assertEqual(report["result"], "partial")
        self.assertEqual(len(report["devices"]), 1)
        device = report["devices"][0]
        self.assertEqual(device["id"], "legion")
        self.assertEqual(device["address"], "192.168.1.149")
        self.assertEqual(device["transport"], "local")
        self.assertEqual(device["result"], "partial")
        self.assertEqual(device["reason"], "client_skipped")
        self.assertEqual(
            device["clients"]["rune"],
            {"status": "skipped", "reason": "profile_missing"},
        )
        for name in ("pi", "gentle_shell", "hermes", "token_bar", "opencode"):
            self.assertEqual(
                device["clients"][name],
                {"status": "updated", "reason": "updated"},
            )
        self.assertEqual(self.ssh_calls(), [])
        self.assertEqual(
            self.read_pi_key(self.local_home)["opencode-go"]["key"], token_a
        )
        self.assertEqual(
            self.read_pi_key(self.local_home)["anthropic"]["key"], "sk-keep-me"
        )
        self.assertEqual(
            self.read_gentle_key(self.local_home)["opencode-go"]["key"], token_a
        )
        self.assertIn(
            f"OPENCODE_GO_API_KEY={token_a}\n",
            self.read_hermes_env(self.local_home),
        )
        self.assertIn(
            "OPENCODE_ZEN_API_KEY=zen-keep\n",
            self.read_hermes_env(self.local_home),
        )
        self.assert_new_clients(self.local_home, token_a)
        self.assertEqual(self.tree_snapshot(self.process_home), process_before)
        self.assertEqual(self.tree_snapshot(self.hosts["192.168.1.149"]), remote_before)

        self.make_profiles(self.hosts["192.168.1.149"], old="sk-fabricated-old")
        local_before = self.tree_snapshot(self.local_home)
        report, _, _ = self.call_dispatch(
            fleet,
            token_b,
            selection=["legion"],
            local_home=self.local_home,
            local_addresses=("192.168.1.31",),
        )
        self.assertEqual(report["result"], "partial")
        device = report["devices"][0]
        self.assertEqual(device["transport"], "ssh")
        self.assertEqual(device["address"], "192.168.1.149")
        self.assertEqual(self.tree_snapshot(self.local_home), local_before)
        self.assertEqual(
            self.read_pi_key(self.local_home)["opencode-go"]["key"], token_a
        )
        self.assertEqual(
            self.read_pi_key(self.hosts["192.168.1.149"])["opencode-go"]["key"],
            token_b,
        )
        calls = self.ssh_calls()
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0]["destination"], "192.168.1.149")
        self.assertEqual(calls[0]["kind"], "dispatch")

    # -- single-address unnamed safety, hostile replies, partial outcomes --

    def test_unnamed_dispatch_targets_77_directly_with_no_alias_or_preflight(self):
        fleet = self.load_fleet()
        token = "sk-fabricated-unnamed"
        home = self.make_profiles(self.hosts["192.168.1.77"])

        report, out, err = self.call_dispatch(
            fleet,
            token,
            selection=["192.168.1.77", "unnamed", "unnamed"],
            usernames={"unnamed": "carol"},
            local_addresses=(),
        )
        self.assert_report_shape(report)
        self.assertEqual((out, err), ("", ""))
        self.assertEqual(report["result"], "partial")
        self.assertEqual(report["exit_code"], 4)
        self.assertEqual(len(report["devices"]), 1)
        device = report["devices"][0]
        self.assertEqual(device["id"], "unnamed")
        self.assertEqual(device["label"], "Windows (.77)")
        self.assertEqual(device["address"], "192.168.1.77")
        self.assertEqual(device["transport"], "ssh")
        self.assertEqual(device["result"], "partial")
        self.assertEqual(device["reason"], "client_skipped")
        self.assertEqual(
            device["clients"]["rune"],
            {"status": "skipped", "reason": "profile_missing"},
        )
        for name in ("pi", "gentle_shell", "hermes", "token_bar", "opencode"):
            self.assertEqual(
                device["clients"][name],
                {"status": "updated", "reason": "updated"},
            )
        self.assertEqual(self.read_pi_key(home)["opencode-go"]["key"], token)
        self.assertEqual(
            self.read_gentle_key(home)["opencode-go"]["key"], token
        )
        self.assertIn(
            f"OPENCODE_GO_API_KEY={token}\n", self.read_hermes_env(home)
        )
        self.assert_new_clients(home, token)

        calls = self.ssh_calls()
        self.assertEqual(len(calls), 1)
        call = calls[0]
        self.assertEqual(call["destination"], "192.168.1.77")
        self.assertEqual(call["kind"], "dispatch")
        self.assertEqual(call["user"], "carol")
        self.assertTrue(call["remote_command"].startswith('py -3 -B -I -c "'))
        self.assertNotIn(token, call["remote_command"])
        self.assertIsNone(call["host_key_alias"])
        self.assertFalse(any("HostKeyAlias" in arg for arg in call["args"]))
        self.assertIn("-T", call["options"])
        for option in (
            "BatchMode=yes",
            "StrictHostKeyChecking=yes",
            "ForwardAgent=no",
            "ForwardX11=no",
            "ClearAllForwardings=yes",
            "ConnectTimeout=10",
            "ServerAliveInterval=10",
            "ServerAliveCountMax=2",
            "NumberOfPasswordPrompts=0",
        ):
            self.assertIn(option, call["options"])
        self.assertFalse(call["token_in_argv"])
        self.assertFalse(call["token_in_env"])
        self.assertEqual(call["stdin"].count(token.encode()), 1)
        first_line, sep, source = call["stdin"].partition(b"\n")
        self.assertEqual(sep, b"\n")
        self.assertEqual(first_line, token.encode("ascii"))
        self.assertEqual(source, RECEIVER.read_bytes())
        self.assertNotIn("192.168.1.60", call["args"])

    def test_unnamed_failure_is_single_attempt_without_alias_or_retry(self):
        fleet = self.load_fleet()
        token = "sk-fabricated-unnamed"
        home = self.make_profiles(self.hosts["192.168.1.77"])
        before = self.tree_snapshot(home)
        self.set_action(
            "192.168.1.77",
            "dispatch",
            {
                "mode": "reply",
                "exit": 255,
                "stdout": "{token} HOSTILE_MARKER",
                "stderr": "{token} HOSTILE_MARKER",
            },
        )

        report, out, err = self.call_dispatch(
            fleet, token, selection=["unnamed"], local_addresses=()
        )
        self.assert_report_shape(report)
        self.assertEqual((out, err), ("", ""))
        self.assertEqual(report["result"], "failed")
        self.assertEqual(report["exit_code"], 1)
        device = report["devices"][0]
        self.assertEqual(device["id"], "unnamed")
        self.assertEqual(device["address"], "192.168.1.77")
        self.assertEqual(device["result"], "failed")
        self.assertEqual(device["reason"], "ssh_failed")
        self.assertEqual(
            device["clients"],
            {
                name: {"status": "skipped", "reason": "not_attempted"}
                for name in CLIENTS
            },
        )
        serialized = json.dumps(report)
        self.assertNotIn(token, serialized)
        self.assertNotIn("HOSTILE_MARKER", serialized)
        self.assertEqual(self.tree_snapshot(home), before)
        calls = self.ssh_calls()
        self.assertEqual(
            [(c["destination"], c["kind"], c["host_key_alias"]) for c in calls],
            [("192.168.1.77", "dispatch", None)],
        )
        self.assertFalse(any("HostKeyAlias" in arg for arg in calls[0]["args"]))
        self.assertEqual(calls[0]["stdin"].count(token.encode()), 1)
        self.assertNotIn("192.168.1.60", calls[0]["args"])

    def test_unnamed_timeout_is_single_attempt_without_alias_or_retry(self):
        fleet = self.load_fleet()
        token = "sk-fabricated-unnamed-timeout"
        home = self.make_profiles(self.hosts["192.168.1.77"])
        before = self.tree_snapshot(home)
        self.set_action(
            "192.168.1.77",
            "dispatch",
            {"mode": "sleep", "seconds": 0.5, "exit": 0, "stdout": ""},
        )
        started = time.monotonic()
        with mock.patch.object(fleet, "SSH_TIMEOUT_SECONDS", 0.1):
            report, out, err = self.call_dispatch(
                fleet, token, selection=["unnamed"], local_addresses=()
            )
        elapsed = time.monotonic() - started
        self.assertLess(elapsed, 0.45)
        self.assert_report_shape(report)
        self.assertEqual((out, err), ("", ""))
        self.assertEqual(report["result"], "failed")
        device = report["devices"][0]
        self.assertEqual(device["id"], "unnamed")
        self.assertEqual(device["address"], "192.168.1.77")
        self.assertEqual(device["reason"], "timeout")
        for client in device["clients"].values():
            self.assertEqual(
                client, {"status": "skipped", "reason": "not_attempted"}
            )
        self.assertNotIn(token, json.dumps(report))
        self.assertEqual(self.tree_snapshot(home), before)
        calls = self.ssh_calls()
        self.assertEqual(
            [(c["destination"], c["kind"], c["host_key_alias"]) for c in calls],
            [("192.168.1.77", "dispatch", None)],
        )
        self.assertFalse(any("HostKeyAlias" in arg for arg in calls[0]["args"]))
        self.assertEqual(calls[0]["stdin"].count(token.encode()), 1)
        self.assertNotIn("192.168.1.60", calls[0]["args"])

    def test_hostile_remote_reply_is_rejected_without_leaking(self):
        fleet = self.load_fleet()
        token = "sk-fabricated-hostile-token"
        self.set_action(
            "192.168.1.31",
            "dispatch",
            {
                "mode": "reply",
                "exit": 0,
                "stdout": '{"HOSTILE_MARKER":"{token}",',
                "stderr": "STDERR_MARKER {token}",
            },
        )
        valid_clients = {
            name: {"status": "updated", "reason": "updated"}
            for name in CLIENTS
        }
        injected_reason = {
            "schema": "opencode-go-switcher.receiver.v3",
            "ok": True,
            "result": "updated",
            "exit_code": 0,
            "clients": {
                name: {
                    "status": "updated",
                    "reason": "{token} HOSTILE_MARKER",
                }
                for name in CLIENTS
            },
        }
        extra_field = {
            "schema": "opencode-go-switcher.receiver.v3",
            "ok": True,
            "result": "updated",
            "exit_code": 0,
            "clients": valid_clients,
            "extra": "HOSTILE_MARKER {token}",
        }
        bad_status = {
            "schema": "opencode-go-switcher.receiver.v3",
            "ok": True,
            "result": "updated",
            "exit_code": 0,
            "clients": {
                **valid_clients,
                "pi": {"status": [], "reason": "updated"},
            },
        }
        bad_result = {
            "schema": "opencode-go-switcher.receiver.v3",
            "ok": True,
            "result": [],
            "exit_code": 0,
            "clients": valid_clients,
        }
        stale_v1 = {
            "schema": "opencode-go-switcher.receiver.v1",
            "ok": True,
            "result": "updated",
            "exit_code": 0,
            "clients": valid_clients,
        }
        missing_new_client = {
            "schema": "opencode-go-switcher.receiver.v3",
            "ok": True,
            "result": "updated",
            "exit_code": 0,
            "clients": {
                name: client
                for name, client in valid_clients.items()
                if name != "opencode"
            },
        }
        extra_client = {
            "schema": "opencode-go-switcher.receiver.v3",
            "ok": True,
            "result": "updated",
            "exit_code": 0,
            "clients": {
                **valid_clients,
                "extra": {"status": "updated", "reason": "updated"},
            },
        }
        cases = [
            ("invalid-json", 0, '{"HOSTILE_MARKER":"{token}",'),
            ("injected-reason", 0, json.dumps(injected_reason)),
            ("extra-field", 0, json.dumps(extra_field)),
            ("bad-status-type", 0, json.dumps(bad_status)),
            ("bad-result-type", 0, json.dumps(bad_result)),
            ("stale-v1", 0, json.dumps(stale_v1)),
            ("missing-new-client", 0, json.dumps(missing_new_client)),
            ("extra-client", 0, json.dumps(extra_client)),
            (
                "exit-mismatch",
                4,
                json.dumps(
                    {
                        "schema": "opencode-go-switcher.receiver.v3",
                        "ok": True,
                        "result": "updated",
                        "exit_code": 0,
                        "clients": valid_clients,
                    }
                ),
            ),
        ]
        for name, exit_code, stdout in cases:
            with self.subTest(name=name):
                self.set_action(
                    "192.168.1.31",
                    "dispatch",
                    {
                        "mode": "reply",
                        "exit": exit_code,
                        "stdout": stdout,
                        "stderr": "STDERR_MARKER {token}",
                    },
                )
                report, out, err = self.call_dispatch(
                    fleet, token, selection=["hexatron"], local_addresses=()
                )
                self.assert_report_shape(report)
                self.assertEqual((out, err), ("", ""))
                self.assertEqual(report["result"], "failed")
                device = report["devices"][0]
                self.assertEqual(device["result"], "failed")
                self.assertEqual(device["reason"], "invalid_response")
                for client in device["clients"].values():
                    self.assertEqual(
                        client,
                        {"status": "skipped", "reason": "not_attempted"},
                    )
                serialized = json.dumps(report)
                for fragment in (token, "HOSTILE_MARKER", "STDERR_MARKER"):
                    self.assertNotIn(fragment, serialized)

    def test_receiver_v3_wire_strictness_rejects_v2_unknown_and_inconsistent_states(self):
        fleet = self.load_fleet()
        token = "sk-fabricated-wire-strict"
        updated_clients = {
            name: {"status": "updated", "reason": "updated"}
            for name in (
                "pi", "gentle_shell", "hermes", "token_bar", "opencode", "rune"
            )
        }
        valid = {
            "schema": "opencode-go-switcher.receiver.v3",
            "ok": True,
            "result": "updated",
            "exit_code": 0,
            "clients": updated_clients,
        }
        cases = {}
        cases["v2-schema"] = dict(valid, schema="opencode-go-switcher.receiver.v2")
        legacy_clients = {
            name: {"status": "updated", "reason": "updated"}
            for name in ("pi", "gentle_shell", "hermes", "token_bar", "opencode")
        }
        cases["v2-old-schema"] = {
            "schema": "opencode-go-switcher.receiver.v2",
            "ok": True,
            "result": "updated",
            "exit_code": 0,
            "clients": legacy_clients,
        }
        cases["missing-rune"] = dict(
            valid,
            clients={k: v for k, v in updated_clients.items() if k != "rune"},
        )
        cases["extra-client"] = dict(
            valid,
            clients={**updated_clients, "extra": {"status": "updated", "reason": "updated"}},
        )
        old_with_rune_reason = dict(updated_clients)
        old_with_rune_reason["pi"] = {
            "status": "failed",
            "reason": "service_unavailable",
        }
        cases["old-client-rune-reason"] = dict(
            valid, result="failed", ok=False, exit_code=1,
            clients=old_with_rune_reason,
        )
        old_with_shared_failed = dict(updated_clients)
        old_with_shared_failed["pi"] = {
            "status": "failed",
            "reason": "shared_with_pi",
        }
        cases["old-client-shared-failed"] = dict(
            valid, result="partial", ok=False, exit_code=4,
            clients=old_with_shared_failed,
        )
        rune_with_legacy_reason = dict(updated_clients)
        rune_with_legacy_reason["rune"] = {
            "status": "failed",
            "reason": "shared_with_pi",
        }
        cases["rune-legacy-reason"] = dict(
            valid, result="failed", ok=False, exit_code=1,
            clients=rune_with_legacy_reason,
        )
        rune_skipped_failed_reason = dict(updated_clients)
        rune_skipped_failed_reason["rune"] = {
            "status": "skipped",
            "reason": "service_unavailable",
        }
        cases["rune-skipped-failed-reason"] = dict(
            valid, result="partial", ok=False, exit_code=4,
            clients=rune_skipped_failed_reason,
        )
        rune_failed_updated_reason = dict(updated_clients)
        rune_failed_updated_reason["rune"] = {
            "status": "failed",
            "reason": "updated",
        }
        cases["rune-failed-updated-reason"] = dict(
            valid, result="failed", ok=False, exit_code=1,
            clients=rune_failed_updated_reason,
        )
        inconsistent_ok = dict(valid, ok=False)
        cases["inconsistent-ok"] = inconsistent_ok
        cases["raw-reason"] = dict(
            valid,
            clients={**updated_clients,
                     "rune": {"status": "updated", "reason": "{token} RAW"}},
        )
        for name, report in cases.items():
            with self.subTest(name=name):
                self.set_action(
                    "192.168.1.31",
                    "dispatch",
                    {
                        "mode": "reply",
                        "exit": 0,
                        "stdout": json.dumps(report),
                        "stderr": "STDERR_MARKER {token}",
                    },
                )
                result, out, err = self.call_dispatch(
                    fleet, token, selection=["hexatron"], local_addresses=()
                )
                self.assert_report_shape(result)
                self.assertEqual((out, err), ("", ""))
                self.assertEqual(result["result"], "failed")
                device = result["devices"][0]
                self.assertEqual(device["reason"], "invalid_response")
                for client in device["clients"].values():
                    self.assertEqual(
                        client, {"status": "skipped", "reason": "not_attempted"}
                    )
                serialized = json.dumps(result)
                for fragment in (token, "RAW", "STDERR_MARKER"):
                    self.assertNotIn(fragment, serialized)

    def test_partial_and_no_profile_clients_are_not_full_success(self):
        fleet = self.load_fleet()
        token = "sk-fabricated-outcomes"
        hex_home = self.make_profiles(
            self.hosts["192.168.1.31"], pi=False, gentle=False, hermes=True
        )
        report, _, _ = self.call_dispatch(
            fleet, token, selection=["hexatron"], local_addresses=()
        )
        self.assert_report_shape(report)
        self.assertEqual(report["result"], "partial")
        self.assertEqual(report["exit_code"], 4)
        self.assertFalse(report["ok"])
        device = report["devices"][0]
        self.assertEqual(device["result"], "partial")
        self.assertFalse(device["ok"])
        self.assertEqual(device["reason"], "client_skipped")
        self.assertEqual(
            device["clients"],
            {
                "pi": {"status": "skipped", "reason": "profile_missing"},
                "gentle_shell": {
                    "status": "skipped",
                    "reason": "profile_missing",
                },
                "hermes": {"status": "updated", "reason": "updated"},
                "token_bar": {
                    "status": "updated",
                    "reason": "updated",
                },
                "opencode": {
                    "status": "updated",
                    "reason": "updated",
                },
                "rune": {
                    "status": "skipped",
                    "reason": "profile_missing",
                },
            },
        )
        self.assertEqual(
            self.read_hermes_env(hex_home).count(token), 1
        )
        self.assert_new_clients(hex_home, token)
        self.assertFalse((hex_home / ".pi" / "agent").exists())
        self.assertFalse((hex_home / ".gentle-shell" / "agent").exists())

        win_home = self.make_profiles(
            self.hosts["192.168.1.42"], pi=False, gentle=True, hermes=True
        )
        corrupt = win_home / ".pi" / "agent" / "auth.json"
        corrupt.parent.mkdir(parents=True, exist_ok=True)
        corrupt.write_bytes(b'{"opencode-go":')
        report, _, _ = self.call_dispatch(
            fleet, token, selection=["windows"], local_addresses=()
        )
        self.assert_report_shape(report)
        self.assertEqual(report["result"], "partial")
        self.assertFalse(report["ok"])
        device = report["devices"][0]
        self.assertEqual(device["result"], "partial")
        self.assertEqual(device["reason"], "client_failed")
        self.assertEqual(
            device["clients"]["pi"],
            {"status": "failed", "reason": "corrupt_json"},
        )
        self.assertEqual(device["clients"]["gentle_shell"]["status"], "updated")
        self.assertEqual(device["clients"]["hermes"]["status"], "updated")
        self.assertEqual(device["clients"]["token_bar"]["status"], "updated")
        self.assertEqual(device["clients"]["opencode"]["status"], "updated")
        self.assertEqual(
            device["clients"]["rune"],
            {"status": "skipped", "reason": "profile_missing"},
        )
        self.assert_new_clients(win_home, token)

        report, _, _ = self.call_dispatch(
            fleet, token, selection=["mac-mini"], local_addresses=()
        )
        self.assert_report_shape(report)
        self.assertEqual(report["result"], "no_profiles")
        self.assertEqual(report["exit_code"], 3)
        self.assertFalse(report["ok"])
        device = report["devices"][0]
        self.assertEqual(device["result"], "no_profiles")
        self.assertEqual(device["reason"], "no_profiles")
        for client in device["clients"].values():
            self.assertEqual(
                client, {"status": "skipped", "reason": "profile_missing"}
            )

    def test_only_new_client_profiles_are_not_full_device_or_fleet_success(self):
        fleet = self.load_fleet()
        token = "sk-fabricated-only-new"
        hex_home = self.hosts["192.168.1.31"]
        (hex_home / ".config" / "token-bar").mkdir(parents=True)
        (hex_home / ".local" / "share" / "opencode").mkdir(parents=True)

        report, out, err = self.call_dispatch(
            fleet, token, selection=["hexatron"], local_addresses=()
        )
        self.assert_report_shape(report)
        self.assertEqual((out, err), ("", ""))
        self.assertEqual(report["result"], "partial")
        self.assertEqual(report["exit_code"], 4)
        self.assertFalse(report["ok"])
        device = report["devices"][0]
        self.assertEqual(device["result"], "partial")
        self.assertEqual(device["reason"], "client_skipped")
        self.assertFalse(device["ok"])
        self.assertEqual(
            device["clients"],
            {
                "pi": {"status": "skipped", "reason": "profile_missing"},
                "gentle_shell": {
                    "status": "skipped",
                    "reason": "profile_missing",
                },
                "hermes": {
                    "status": "skipped",
                    "reason": "profile_missing",
                },
                "token_bar": {
                    "status": "updated",
                    "reason": "updated",
                },
                "opencode": {
                    "status": "updated",
                    "reason": "updated",
                },
                "rune": {
                    "status": "skipped",
                    "reason": "profile_missing",
                },
            },
        )
        self.assertEqual(
            self.read_token_bar_key(hex_home),
            {"opencodeGoKey": token},
        )
        self.assertEqual(
            self.read_opencode_auth(hex_home),
            {"opencode-go": {"type": "api", "key": token}},
        )
        for directory in (".pi", ".gentle-shell", ".hermes"):
            self.assertFalse((hex_home / directory).exists())
        self.assertNotIn(token, json.dumps(report))
        calls = self.ssh_calls()
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0]["destination"], "192.168.1.31")
        self.assertEqual(calls[0]["kind"], "dispatch")

        old_home = self.hosts["192.168.1.42"]
        self.make_profiles(
            old_home, token_bar=False, opencode=False, old="sk-fabricated-old"
        )
        report, out, err = self.call_dispatch(
            fleet, token, selection=["windows"], local_addresses=()
        )
        self.assert_report_shape(report)
        self.assertEqual((out, err), ("", ""))
        self.assertEqual(report["result"], "partial")
        self.assertEqual(report["exit_code"], 4)
        self.assertFalse(report["ok"])
        device = report["devices"][0]
        self.assertEqual(device["result"], "partial")
        self.assertEqual(device["reason"], "client_skipped")
        for client in ("pi", "gentle_shell", "hermes"):
            self.assertEqual(
                device["clients"][client],
                {"status": "updated", "reason": "updated"},
            )
        for client in ("token_bar", "opencode", "rune"):
            self.assertEqual(
                device["clients"][client],
                {"status": "skipped", "reason": "profile_missing"},
            )
        self.assertFalse((old_home / ".config").exists())
        self.assertFalse((old_home / ".local").exists())
        self.assertNotIn(token, json.dumps(report))

    def test_safe_partial_results_when_one_host_fails(self):
        fleet = self.load_fleet()
        token = "sk-fabricated-partial"
        hex_home = self.make_profiles(self.hosts["192.168.1.31"])
        self.set_action(
            "192.168.1.17",
            "dispatch",
            {
                "mode": "reply",
                "exit": 255,
                "stderr": "HOSTILE_MARKER {token}",
            },
        )
        report, out, err = self.call_dispatch(
            fleet,
            token,
            selection=["hexatron", "mac-mini"],
            local_addresses=(),
        )
        self.assert_report_shape(report)
        self.assertEqual((out, err), ("", ""))
        self.assertEqual(report["result"], "partial")
        self.assertEqual(report["exit_code"], 4)
        self.assertFalse(report["ok"])
        hex_device, mac_device = report["devices"]
        self.assertEqual(hex_device["id"], "hexatron")
        self.assertEqual(hex_device["result"], "partial")
        self.assertEqual(hex_device["reason"], "client_skipped")
        self.assertEqual(
            hex_device["clients"]["rune"],
            {"status": "skipped", "reason": "profile_missing"},
        )
        for client in ("pi", "gentle_shell", "hermes", "token_bar", "opencode"):
            self.assertEqual(
                hex_device["clients"][client],
                {"status": "updated", "reason": "updated"},
            )
        self.assertEqual(mac_device["id"], "mac-mini")
        self.assertEqual(mac_device["result"], "failed")
        self.assertEqual(mac_device["reason"], "ssh_failed")
        for client in mac_device["clients"].values():
            self.assertEqual(
                client, {"status": "skipped", "reason": "not_attempted"}
            )
        self.assertEqual(
            self.read_pi_key(hex_home)["opencode-go"]["key"], token
        )
        serialized = json.dumps(report)
        self.assertNotIn(token, serialized)
        self.assertNotIn("HOSTILE_MARKER", serialized)


if __name__ == "__main__":
    unittest.main()
    unittest.main()
    unittest.main()
