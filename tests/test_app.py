"""Behavior tests for the OpenCode Go Switcher GTK 3 desktop window.

Tests run real GTK under Xvfb with disposable homes, synthetic tokens, an
injected fake keyring store, and a fake dispatch/SSH seam. They never touch
real keyrings, user profiles, credentials, hosts, or network targets.
"""

import contextlib
import functools
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock
import warnings

warnings.filterwarnings("ignore", category=DeprecationWarning)


ROOT = Path(__file__).resolve().parent.parent
APP = ROOT / "app.py"
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import gi

gi.require_version("Gtk", "3.0")
from gi.repository import GLib, Gtk


DESCRIPTION = (
    "La aplicación enviará la clave elegida por SSH a los equipos "
    "seleccionados. Requiere confiar en cada destino."
)
ALL_IDS = [
    "hexatron",
    "windows",
    "mac-mini",
    "legion",
    "unnamed",
    "macbook-neo",
]
CLIENTS = ("pi", "gentle_shell", "hermes", "token_bar", "opencode", "rune")
TOKENS = {"A": "sk-fake-slot-A", "B": "sk-fake-slot-B"}
INVENTORY = {
    "hexatron": ("Hexatron", ["192.168.1.31"]),
    "windows": ("Windows", ["192.168.1.42"]),
    "mac-mini": ("Mac mini", ["192.168.1.17"]),
    "legion": ("Legion", ["192.168.1.149"]),
    "unnamed": ("Windows (.77)", ["192.168.1.77"]),
    "macbook-neo": ("MacBook Neo", ["192.168.1.97"]),
}


def collect_label_texts(widget):
    texts = []

    def visit(node):
        if isinstance(node, Gtk.Label):
            texts.append(node.get_text())
        if isinstance(node, Gtk.Container):
            for child in node.get_children():
                visit(child)

    visit(widget)
    return texts


def scroll_ancestor(widget):
    parent = widget.get_parent()
    while parent is not None:
        if isinstance(parent, Gtk.ScrolledWindow):
            return parent
        parent = parent.get_parent()
    return None


def drain_events():
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        for _ in range(4):
            progressed = False
            context = GLib.MainContext.default()
            while context.pending():
                progressed = True
                context.iteration(False)
            while Gtk.events_pending():
                progressed = True
                Gtk.main_iteration_do(False)
            if not progressed:
                break


def pump_until(test, predicate, description, timeout=6.0):
    deadline = time.monotonic() + timeout
    while not predicate():
        if time.monotonic() > deadline:
            test.fail("timed out waiting for " + description)
        drain_events()
        time.sleep(0.002)
    drain_events()


class FakeStore:
    def __init__(self, values=None, load_failure=None, save_failure=None):
        self.values = dict(values or {})
        self.load_failure = load_failure
        self.save_failure = save_failure
        self.load_calls = []
        self.save_attempts = []

    def load(self, slot):
        self.load_calls.append(slot)
        if self.load_failure is not None:
            raise self.load_failure
        return self.values.get(slot)

    def save(self, slot, token):
        self.save_attempts.append((slot, token))
        if self.save_failure is not None:
            raise self.save_failure
        self.values[slot] = token


class FakeDispatch:
    def __init__(self, report=None, gate=None, error=None, returned=None):
        self.report = report
        self.gate = gate
        self.error = error
        self.returned = returned
        self.calls = []

    def __call__(self, token, *, selection=None, usernames=None, **kwargs):
        self.calls.append(
            {
                "token": token,
                "selection": list(selection or []),
                "usernames": dict(usernames or {}),
                "thread": threading.current_thread(),
            }
        )
        if self.gate is not None:
            self.gate.wait(5)
        if self.error is not None:
            raise self.error
        if self.returned is not None:
            self.returned.set()
        return self.report


def make_client(status="updated", reason=None):
    if reason is None:
        reason = (
            "updated"
            if status == "updated"
            else "profile_missing"
            if status == "skipped"
            else "corrupt_json"
        )
    return {"status": status, "reason": reason}


def make_device(device_id, result="updated", reason=None, clients=None, transport="ssh", address=None):
    label, addresses = INVENTORY[device_id]
    if reason is None:
        reason = {
            "updated": "updated",
            "partial": "client_skipped",
            "failed": "client_failed",
            "no_profiles": "no_profiles",
        }[result]
    if clients is None:
        if result == "updated":
            clients = {name: make_client() for name in CLIENTS}
        elif result == "partial":
            clients = {
                "pi": make_client(),
                "gentle_shell": make_client("skipped"),
                "hermes": make_client("failed"),
                "token_bar": make_client("skipped"),
                "opencode": make_client("failed"),
                "rune": make_client("skipped", "profile_missing"),
            }
        elif result == "failed":
            clients = {
                name: make_client("skipped", "not_attempted")
                for name in CLIENTS
            }
        else:
            clients = {
                name: make_client("skipped", "profile_missing")
                for name in CLIENTS
            }
    return {
        "id": device_id,
        "label": label,
        "address": addresses[0] if address is None else address,
        "transport": transport,
        "ok": result == "updated",
        "result": result,
        "reason": reason,
        "clients": clients,
    }


def make_report(result, devices):
    exit_codes = {"updated": 0, "failed": 1, "invalid_input": 2, "no_profiles": 3, "partial": 4}
    return {
        "schema": "opencode-go-switcher.fleet.v3",
        "ok": result == "updated",
        "result": result,
        "exit_code": exit_codes[result],
        "devices": devices,
    }


FAKE_SSH = r'''#!__PYTHON__
import json
import os
import subprocess
import sys

with open(os.environ["FAKE_SSH_CONFIG"], "r", encoding="utf-8") as handle:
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
        index += 2
    else:
        break
destination = args[index]
remote_command = " ".join(args[index + 1:])
stdin_data = sys.stdin.buffer.read()
token = stdin_data.split(b"\n", 1)[0].decode("ascii", "replace") if stdin_data else ""
host_key_alias = None
for pos, value in enumerate(options):
    if value == "-o" and pos + 1 < len(options):
        option = options[pos + 1]
        if option.startswith("HostKeyAlias="):
            host_key_alias = option.split("=", 1)[1]
entry = {
    "destination": destination,
    "user": user,
    "kind": "dispatch" if stdin_data else "preflight",
    "host_key_alias": host_key_alias,
    "remote_command": remote_command,
    "token_in_argv": bool(token) and any(token in arg for arg in args),
    "token_in_env": bool(token) and any(token in value for value in os.environ.values()),
}
with open(os.environ["FAKE_SSH_LOG"], "a", encoding="utf-8") as handle:
    handle.write(json.dumps(entry) + "\n")
homes = config.get("homes", {})
if destination not in homes:
    sys.exit(255)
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
    timeout=20,
    check=False,
)
sys.stdout.buffer.write(completed.stdout)
sys.stdout.buffer.flush()
sys.stderr.buffer.write(completed.stderr)
sys.stderr.buffer.flush()
sys.exit(completed.returncode)
'''


class AppTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # GLib caches TMPDIR for the process lifetime, so keep one disposable
        # process-level temp root while giving every test its own HOME/XDG dirs.
        cls._tmp_root = tempfile.mkdtemp(prefix="ogs-app-tmp-")

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls._tmp_root, ignore_errors=True)

    def setUp(self):
        self._temp = tempfile.TemporaryDirectory(prefix="ogs-app-")
        self.base = Path(self._temp.name)
        self.home = self.base / "home"
        self.home.mkdir()
        self._env = mock.patch.dict(
            os.environ,
            {
                "HOME": str(self.home),
                "USERPROFILE": str(self.home),
                "XDG_CONFIG_HOME": str(self.base / "xdg-config"),
                "XDG_STATE_HOME": str(self.base / "xdg-state"),
                "XDG_DATA_HOME": str(self.base / "xdg-data"),
                "XDG_RUNTIME_DIR": str(self.base / "xdg-runtime"),
                "XDG_CACHE_HOME": str(self.base / "xdg-cache"),
                "TMPDIR": self._tmp_root,
                "TMP": self._tmp_root,
                "TEMP": self._tmp_root,
                "LC_ALL": "C",
                "TZ": "UTC",
            },
            clear=False,
        )
        self._env.start()
        self.apps = []
        self.dialogs = []

    def tearDown(self):
        for app in reversed(self.apps):
            window = getattr(app, "window", None)
            if window is not None:
                try:
                    window.destroy()
                except Exception:
                    pass
        for dialog in self.dialogs:
            try:
                dialog.destroy()
            except Exception:
                pass
        drain_events()
        self._env.stop()
        self._temp.cleanup()

    # -- helpers ---------------------------------------------------------

    def load_app(self):
        cached = getattr(self, "_app_module", None)
        if cached is not None:
            return cached
        self.assertTrue(APP.is_file(), "app.py is not implemented yet")
        spec = importlib.util.spec_from_file_location("app_under_test", APP)
        self.assertIsNotNone(spec)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        self._app_module = module
        return module

    def make_app(self, store=None, dispatch=None):
        module = self.load_app()
        app = module.SwitcherApp(
            store=FakeStore() if store is None else store,
            dispatch=FakeDispatch() if dispatch is None else dispatch,
        )
        self.apps.append(app)
        return app, module

    def show(self, app):
        app.show()
        drain_events()
        if getattr(app, "confirm_dialog", None) is not None:
            self.dialogs.append(app.confirm_dialog)

    def window_texts(self, app):
        texts = collect_label_texts(app.window)
        texts.append(app.window.get_title() or "")
        for name in ("token_entry", "feedback_label", "apply_hint"):
            widget = getattr(app, name, None)
            if isinstance(widget, Gtk.Entry):
                texts.append(widget.get_text())
            elif isinstance(widget, Gtk.Label):
                texts.append(widget.get_text())
        if getattr(app, "confirm_dialog", None) is not None:
            texts.extend(collect_label_texts(app.confirm_dialog))
        return texts

    # -- window and slots -------------------------------------------------

    def test_import_has_no_side_effects(self):
        before = sorted(str(p.relative_to(self.base)) for p in self.base.rglob("*"))
        env = dict(os.environ)
        env.update({"GSETTINGS_BACKEND": "memory", "NO_AT_BRIDGE": "1"})
        source = (
            "import app\n"
            "from gi.repository import Gtk\n"
            "assert not Gtk.Window.list_toplevels()\n"
        )
        completed = subprocess.run(
            [sys.executable, "-B", "-c", source],
            cwd=str(ROOT),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=20,
            check=False,
        )
        self.assertEqual(
            completed.returncode,
            0,
            completed.stderr.decode("utf-8", "replace"),
        )
        self.assertEqual(completed.stdout, b"")
        self.assertEqual(completed.stderr, b"")
        after = sorted(str(p.relative_to(self.base)) for p in self.base.rglob("*"))
        self.assertEqual(after, before)

    def test_empty_window_shows_inventory_slots_description_accessibility_and_no_online_claims(self):
        app, _ = self.make_app(FakeStore())
        self.show(app)
        self.assertEqual(app.window.get_title(), "OpenCode Go Switcher")
        self.assertEqual(list(app.device_checks), ALL_IDS)
        self.assertEqual(len(app.device_checks), 6)
        self.assertEqual(
            app.device_checks["windows"].get_label(),
            "Windows — 192.168.1.42",
        )
        self.assertEqual(
            app.device_checks["unnamed"].get_label(),
            "Windows (.77) — 192.168.1.77",
        )
        self.assertEqual(
            app.device_checks["macbook-neo"].get_label(),
            "MacBook Neo — 192.168.1.97",
        )
        self.assertNotIn("Unnamed machine", app.device_checks["unnamed"].get_label())
        self.assertNotIn("192.168.1.60", app.device_checks["unnamed"].get_label())
        self.assertEqual(
            sum("192.168.1.77" in c.get_label() for c in app.device_checks.values()),
            1,
        )
        self.assertEqual(
            sum("192.168.1.97" in c.get_label() for c in app.device_checks.values()),
            1,
        )
        self.assertEqual(
            sum("192.168.1.60" in c.get_label() for c in app.device_checks.values()),
            0,
        )
        texts = self.window_texts(app)
        self.assertNotIn(DESCRIPTION, texts)
        joined = "\n".join(texts)
        self.assertNotIn("192.168.1.60", joined)
        self.assertNotIn("aplicación", joined)
        self.assertNotIn("Requiere confiar", joined)
        self.assertIn("over SSH", joined)
        self.assertIn("Legion", joined)
        self.assertNotIn("online", joined.lower())
        self.assertNotIn("offline", joined.lower())
        self.assertNotIn("sk-fake", joined)
        self.assertIn("Token Bar", joined)
        self.assertIn("Rune", joined)
        self.assertIn("Pi, Gentle Shell, Hermes, Token Bar, OpenCode, and Rune", joined)
        self.assertFalse(app.token_entry.get_visibility())
        self.assertEqual(set(app.slot_radios), {"A", "B"})
        self.assertEqual(app.slot_state_labels["A"].get_text(), "Empty")
        self.assertEqual(app.slot_state_labels["B"].get_text(), "Empty")
        self.assertEqual(app.apply_button.get_label(), "Apply slot A…")
        self.assertFalse(app.apply_button.get_sensitive())
        self.assertIn("Select at least one device.", app.apply_hint.get_text())
        for device_id in ALL_IDS:
            self.assertFalse(app.device_checks[device_id].get_active())
        self.assertFalse(app.select_all_check.get_active())
        for widget in [
            app.token_entry,
            app.save_button,
            app.apply_button,
            app.select_all_check,
            *app.device_checks.values(),
            *app.username_entries.values(),
            *app.slot_radios.values(),
        ]:
            accessible = widget.get_accessible()
            self.assertIsNotNone(accessible)
            self.assertTrue(accessible.get_name())
        self.assertEqual(len(app.username_entries), 6)
        app.slot_radios["B"].set_active(True)
        drain_events()
        self.assertEqual(app.save_button.get_label(), "Save to slot B")
        self.assertEqual(app.apply_button.get_label(), "Apply slot B…")

    def test_initial_window_shows_keyboard_accessible_primary_apply_above_fold(self):
        store = FakeStore({"A": TOKENS["A"]})
        app, _ = self.make_app(store, FakeDispatch())
        app.select_all_check.clicked()
        drain_events()
        self.show(app)
        pump_until(
            self,
            lambda: app.window.get_realized()
            and app.apply_button.get_realized()
            and app.apply_button.get_allocation().height > 0,
            "realized initial layout",
        )
        size = app.window.get_size()
        self.assertEqual((size.width, size.height), (1040, 700))
        content = app.window.get_child()
        visible_width = content.get_allocation().width
        visible_height = content.get_allocation().height
        x, y = app.apply_button.translate_coordinates(content, 0, 0)
        allocation = app.apply_button.get_allocation()
        self.assertGreaterEqual(x, 0)
        self.assertGreaterEqual(y, 0)
        self.assertLessEqual(y + allocation.height, visible_height)
        self.assertLessEqual(x + allocation.width, visible_width)

        def scroll_ancestor(widget):
            parent = widget.get_parent()
            while parent is not None and parent is not app.window:
                if isinstance(parent, Gtk.ScrolledWindow):
                    return parent
                parent = parent.get_parent()
            return None

        def has_scroll_ancestor(widget):
            parent = widget.get_parent()
            while parent is not None and parent is not app.window:
                if isinstance(parent, (Gtk.ScrolledWindow, Gtk.Viewport)):
                    return True
                parent = parent.get_parent()
            return False

        self.assertFalse(has_scroll_ancestor(app.apply_button))
        self.assertFalse(has_scroll_ancestor(app.apply_hint))
        self.assertFalse(has_scroll_ancestor(app.feedback_label))
        scroller = scroll_ancestor(app.device_checks["unnamed"])
        self.assertIsNotNone(scroller)
        results_scroller = scroll_ancestor(app.results_grid)
        self.assertIsNotNone(results_scroller)
        self.assertIsNot(results_scroller, scroller)
        self.assertIs(scroll_ancestor(results_scroller), scroller)
        self.assertEqual(
            results_scroller.get_policy().hscrollbar_policy,
            Gtk.PolicyType.AUTOMATIC,
        )
        adjustment = results_scroller.get_hadjustment()
        self.assertGreater(
            adjustment.get_upper(),
            adjustment.get_page_size(),
            "sixth client column must be horizontally reachable",
        )
        for device_check in app.device_checks.values():
            self.assertIs(scroll_ancestor(device_check), scroller)
        policy = scroller.get_policy()
        self.assertEqual(
            policy.hscrollbar_policy, Gtk.PolicyType.AUTOMATIC
        )
        self.assertEqual(
            policy.vscrollbar_policy, Gtk.PolicyType.AUTOMATIC
        )
        self.assertTrue(app.apply_button.get_can_focus())
        self.assertTrue(app.apply_button.get_sensitive())
        self.assertIn(
            "suggested-action",
            app.apply_button.get_style_context().list_classes(),
        )
        app.apply_button.grab_focus()
        drain_events()
        self.assertIs(app.window.get_focus(), app.apply_button)
        self.assertIn("Apply", app.apply_button.get_accessible().get_name())

    def test_save_validation_replacement_and_persistence_across_windows(self):
        store = FakeStore()
        dispatch = FakeDispatch()
        app, _ = self.make_app(store, dispatch)
        self.show(app)
        app.token_entry.set_text(TOKENS["A"])
        app.save_button.clicked()
        drain_events()
        self.assertEqual(store.save_attempts, [("A", TOKENS["A"])])
        self.assertEqual(store.values, {"A": TOKENS["A"]})
        self.assertEqual(app.token_entry.get_text(), "")
        self.assertEqual(app.slot_state_labels["A"].get_text(), "Saved in keyring")
        feedback = app.feedback_label.get_text()
        self.assertIn("Token saved to slot A", feedback)
        self.assertIn("not been applied", feedback)
        self.assertNotIn(TOKENS["A"], "\n".join(self.window_texts(app)))

        replacement = "sk-fake-slot-A2"
        app.token_entry.set_text(replacement)
        app.save_button.clicked()
        drain_events()
        self.assertEqual(store.values["A"], replacement)
        self.assertEqual(app.token_entry.get_text(), "")
        self.assertNotIn(replacement, "\n".join(self.window_texts(app)))

        app.slot_radios["B"].set_active(True)
        drain_events()
        app.token_entry.set_text(TOKENS["B"])
        app.save_button.clicked()
        drain_events()
        self.assertEqual(store.values["B"], TOKENS["B"])
        self.assertEqual(app.slot_state_labels["B"].get_text(), "Saved in keyring")
        self.assertEqual(app.token_entry.get_text(), "")
        self.assertEqual(dispatch.calls, [])

        attempts_before = len(store.save_attempts)
        for bad in ("", "bad token", "sk-" + "a" * 513, "sk-ñ"):
            with self.subTest(bad=repr(bad)[:24]):
                app.token_entry.set_text(bad)
                app.save_button.clicked()
                drain_events()
                self.assertEqual(len(store.save_attempts), attempts_before)
                self.assertEqual(app.token_entry.get_text(), "")
                self.assertIn("not saved", app.feedback_label.get_text())
                if bad:
                    self.assertNotIn(bad, "\n".join(self.window_texts(app)))

        app.window.destroy()
        drain_events()
        app2, _ = self.make_app(store, FakeDispatch())
        self.show(app2)
        self.assertEqual(app2.slot_state_labels["A"].get_text(), "Saved in keyring")
        self.assertEqual(app2.slot_state_labels["B"].get_text(), "Saved in keyring")
        joined = "\n".join(self.window_texts(app2))
        for secret in (TOKENS["A"], replacement, TOKENS["B"]):
            self.assertNotIn(secret, joined)

    def test_locked_and_unavailable_keyring_are_safe_recoverable_and_save_failure_clears_token(self):
        module = self.load_app()
        keyring_error = module.KeyringError
        store = FakeStore(
            values={"A": TOKENS["A"]},
            load_failure=keyring_error("locked"),
        )
        app, _ = self.make_app(store, FakeDispatch())
        self.show(app)
        self.assertIn("locked", app.keyring_message.get_text())
        self.assertIn("Retry", app.keyring_message.get_text())
        self.assertTrue(app.keyring_message.get_visible())
        self.assertTrue(app.retry_button.get_visible())
        self.assertFalse(app.save_button.get_sensitive())
        self.assertFalse(app.token_entry.get_sensitive())
        self.assertFalse(app.apply_button.get_sensitive())
        self.assertNotIn(TOKENS["A"], "\n".join(self.window_texts(app)))
        self.assertEqual(app.slot_state_labels["A"].get_text(), "Not loaded")
        store.load_failure = None
        app.retry_button.clicked()
        drain_events()
        self.assertEqual(app.slot_state_labels["A"].get_text(), "Saved in keyring")
        self.assertEqual(app.slot_state_labels["B"].get_text(), "Empty")
        self.assertFalse(app.keyring_message.get_visible())
        self.assertFalse(app.retry_button.get_visible())
        self.assertTrue(app.save_button.get_sensitive())
        self.assertTrue(app.token_entry.get_sensitive())

        private_store = FakeStore(
            load_failure=RuntimeError(
                "private /home/secret token=" + TOKENS["A"] + " locked?"
            )
        )
        app2, _ = self.make_app(private_store, FakeDispatch())
        self.show(app2)
        joined = "\n".join(self.window_texts(app2))
        self.assertNotIn("private", joined)
        self.assertNotIn("/home/secret", joined)
        self.assertNotIn(TOKENS["A"], joined)
        self.assertNotIn("RuntimeError", joined)
        self.assertIn("unavailable", app2.keyring_message.get_text().lower())
        self.assertTrue(app2.retry_button.get_visible())

        bad_store = FakeStore(values={"A": "not a valid token private"})
        app3, _ = self.make_app(bad_store, FakeDispatch())
        self.show(app3)
        self.assertEqual(app3.slot_state_labels["A"].get_text(), "Invalid stored value")
        self.assertIn("invalid", app3.feedback_label.get_text().lower())
        self.assertNotIn(
            "not a valid token private", "\n".join(self.window_texts(app3))
        )

        fail_store = FakeStore(
            save_failure=RuntimeError(
                "keyring error token=" + TOKENS["B"] + " private"
            )
        )
        app4, _ = self.make_app(fail_store, FakeDispatch())
        self.show(app4)
        app4.slot_radios["B"].set_active(True)
        drain_events()
        app4.token_entry.set_text(TOKENS["B"])
        app4.save_button.clicked()
        drain_events()
        self.assertEqual(fail_store.save_attempts, [("B", TOKENS["B"])])
        self.assertEqual(fail_store.values, {})
        self.assertEqual(app4.token_entry.get_text(), "")
        joined = "\n".join(self.window_texts(app4))
        self.assertNotIn(TOKENS["B"], joined)
        self.assertNotIn("private", joined)
        self.assertNotIn("RuntimeError", joined)
        self.assertIn("not saved to slot B", app4.feedback_label.get_text())
        self.assertEqual(app4.slot_state_labels["B"].get_text(), "Empty")
        fail_store.save_failure = None
        app4.token_entry.set_text(TOKENS["B"])
        app4.save_button.clicked()
        drain_events()
        self.assertEqual(fail_store.values, {"B": TOKENS["B"]})
        self.assertEqual(app4.slot_state_labels["B"].get_text(), "Saved in keyring")

    # -- apply, confirmation, results, concurrency ----------------------

    def test_apply_confirmation_cancels_and_confirms_with_slot_targets_and_usernames(self):
        store = FakeStore({"A": TOKENS["A"], "B": TOKENS["B"]})
        report = make_report(
            "updated", [make_device("hexatron"), make_device("windows")]
        )
        dispatch = FakeDispatch(report=report)
        app, _ = self.make_app(store, dispatch)
        self.show(app)
        app.device_checks["hexatron"].set_active(True)
        app.device_checks["windows"].set_active(True)
        app.username_entries["windows"].set_text("alice")
        app.username_entries["mac-mini"].set_text("bob")
        drain_events()
        self.assertTrue(app.apply_button.get_sensitive())
        self.assertIn(
            "Ready to apply slot A to 2 selected device(s)",
            app.apply_hint.get_text(),
        )
        app.apply_button.clicked()
        drain_events()
        dialog = app.confirm_dialog
        self.assertIsNotNone(dialog)
        self.assertTrue(dialog.get_visible())
        self.assertEqual(dispatch.calls, [])
        texts = collect_label_texts(dialog)
        joined = "\n".join(texts)
        self.assertIn("slot A", joined)
        self.assertIn("Hexatron — 192.168.1.31", joined)
        self.assertIn("Windows — 192.168.1.42", joined)
        self.assertIn("alice", joined)
        self.assertNotIn("bob", joined)
        self.assertIn(DESCRIPTION, texts)
        self.assertIn("Rune", joined)
        self.assertIn("open rune", joined.lower())
        self.assertIn("over SSH", joined)
        self.assertNotIn(TOKENS["A"], joined)
        self.assertNotIn(TOKENS["B"], joined)
        app.apply_button.clicked()
        drain_events()
        self.assertIs(app.confirm_dialog, dialog)
        self.assertEqual(dispatch.calls, [])
        dialog.response(Gtk.ResponseType.CANCEL)
        drain_events()
        self.assertIsNone(app.confirm_dialog)
        self.assertEqual(dispatch.calls, [])
        self.assertIn("cancelled", app.feedback_label.get_text().lower())
        self.assertIn("No results yet", app.result_summary.get_text())

        app.apply_button.clicked()
        drain_events()
        dialog = app.confirm_dialog
        self.assertIsNotNone(dialog)
        dialog.response(Gtk.ResponseType.OK)
        pump_until(self, lambda: not app.running, "dispatch completion")
        self.assertEqual(len(dispatch.calls), 1)
        call = dispatch.calls[0]
        self.assertEqual(call["token"], TOKENS["A"])
        self.assertEqual(call["selection"], ["hexatron", "windows"])
        self.assertEqual(call["usernames"], {"windows": "alice"})
        self.assertIsNot(call["thread"], threading.current_thread())
        self.assertIsNone(app.confirm_dialog)
        self.assertIn("Complete", app.result_summary.get_text())
        self.assertNotIn(TOKENS["A"], "\n".join(self.window_texts(app)))

    def test_select_all_full_inventory_subset_and_empty_slot_guard(self):
        store = FakeStore({"A": TOKENS["A"], "B": TOKENS["B"]})
        dispatch = FakeDispatch(
            report=make_report(
                "updated", [make_device(device_id) for device_id in ALL_IDS]
            )
        )
        app, _ = self.make_app(store, dispatch)
        self.show(app)
        app.select_all_check.clicked()
        drain_events()
        self.assertTrue(app.select_all_check.get_active())
        self.assertTrue(all(check.get_active() for check in app.device_checks.values()))
        self.assertIn(
            "Ready to apply slot A to 6 selected device(s)",
            app.apply_hint.get_text(),
        )
        app.username_entries["unnamed"].set_text("carol")
        app.username_entries["macbook-neo"].set_text("dave")
        app.apply_button.clicked()
        drain_events()
        joined = "\n".join(collect_label_texts(app.confirm_dialog))
        self.assertIn("Selected targets (6):", joined)
        for target in (
            "Hexatron — 192.168.1.31",
            "Windows — 192.168.1.42",
            "Mac mini — 192.168.1.17",
            "Legion — 192.168.1.149",
            "Windows (.77) — 192.168.1.77",
            "MacBook Neo — 192.168.1.97",
        ):
            self.assertIn(target, joined)
        self.assertNotIn("192.168.1.60", joined)
        self.assertIn("SSH username: carol", joined)
        self.assertIn("SSH username: dave", joined)
        self.assertIn("local controller", joined)
        app.confirm_dialog.response(Gtk.ResponseType.OK)
        pump_until(self, lambda: not app.running, "full inventory dispatch")
        self.assertEqual(dispatch.calls[-1]["selection"], ALL_IDS)
        self.assertEqual(
            dispatch.calls[-1]["usernames"],
            {"unnamed": "carol", "macbook-neo": "dave"},
        )

        dispatch.report = make_report(
            "updated", [make_device("windows"), make_device("unnamed")]
        )
        app.select_all_check.clicked()
        drain_events()
        self.assertFalse(any(check.get_active() for check in app.device_checks.values()))
        app.device_checks["windows"].set_active(True)
        app.device_checks["unnamed"].set_active(True)
        app.username_entries["hexatron"].set_text("unused")
        app.username_entries["windows"].set_text("bob")
        drain_events()
        app.slot_radios["B"].set_active(True)
        drain_events()
        app.apply_button.clicked()
        drain_events()
        joined = "\n".join(collect_label_texts(app.confirm_dialog))
        self.assertIn("slot B", joined)
        self.assertIn("Windows — 192.168.1.42", joined)
        self.assertIn("Windows (.77) — 192.168.1.77", joined)
        self.assertNotIn("MacBook Neo", joined)
        self.assertNotIn("unused", joined)
        self.assertNotIn("dave", joined)
        app.confirm_dialog.response(Gtk.ResponseType.OK)
        pump_until(self, lambda: not app.running, "subset dispatch")
        self.assertEqual(dispatch.calls[-1]["token"], TOKENS["B"])
        self.assertEqual(dispatch.calls[-1]["selection"], ["windows", "unnamed"])
        self.assertEqual(
            dispatch.calls[-1]["usernames"], {"windows": "bob", "unnamed": "carol"}
        )

        empty_dispatch = FakeDispatch()
        empty_app, _ = self.make_app(FakeStore({"A": TOKENS["A"]}), empty_dispatch)
        self.show(empty_app)
        empty_app.slot_radios["B"].set_active(True)
        empty_app.select_all_check.clicked()
        drain_events()
        self.assertFalse(empty_app.apply_button.get_sensitive())
        self.assertIn(
            "Save a token to the selected slot first",
            empty_app.apply_hint.get_text(),
        )
        empty_app.apply_button.clicked()
        drain_events()
        self.assertIsNone(empty_app.confirm_dialog)
        self.assertEqual(empty_dispatch.calls, [])

    def test_results_columns_show_distinct_clients_partial_ssh_failure_and_restart(self):
        store = FakeStore({"A": TOKENS["A"]})
        devices = [
            make_device(
                "hexatron",
                result="partial",
                reason="client_skipped",
                clients={
                    "pi": make_client("updated"),
                    "gentle_shell": make_client("skipped", "profile_missing"),
                    "hermes": make_client("failed", "corrupt_env"),
                    "token_bar": make_client("failed", "corrupt_json"),
                    "opencode": make_client("skipped", "profile_missing"),
                    "rune": make_client("skipped", "profile_missing"),
                },
            ),
            make_device("windows", result="failed", reason="ssh_failed"),
            make_device(
                "legion",
                result="updated",
                transport="local",
                address="192.168.1.149",
            ),
            make_device(
                "unnamed",
                result="no_profiles",
                reason="no_profiles",
                clients={
                    "pi": make_client("skipped", "profile_missing"),
                    "gentle_shell": make_client("skipped", "linked_to_missing_pi"),
                    "hermes": make_client("skipped", "profile_missing"),
                    "token_bar": make_client("skipped", "profile_missing"),
                    "opencode": make_client("skipped", "profile_missing"),
                    "rune": make_client("skipped", "profile_missing"),
                },
                address="192.168.1.77",
            ),
        ]
        dispatch = FakeDispatch(report=make_report("partial", devices))
        app, _ = self.make_app(store, dispatch)
        self.show(app)
        app.select_all_check.clicked()
        drain_events()
        app.apply_button.clicked()
        drain_events()
        app.confirm_dialog.response(Gtk.ResponseType.OK)
        pump_until(self, lambda: not app.running, "partial dispatch")
        summary = app.result_summary.get_text()
        self.assertIn("Partial", summary)
        self.assertNotIn("Complete", summary)
        self.assertNotIn("all selected clients updated", summary.lower())
        self.assertIn("not full success", app.result_detail.get_text().lower())
        self.assertIn("open rune", app.result_detail.get_text().lower())
        results_scroller = scroll_ancestor(app.results_grid)
        self.assertIsNotNone(results_scroller)
        self.assertEqual(
            results_scroller.get_policy(),
            (Gtk.PolicyType.AUTOMATIC, Gtk.PolicyType.AUTOMATIC),
        )
        adjustment = results_scroller.get_hadjustment()
        self.assertGreater(
            adjustment.get_upper(),
            adjustment.get_page_size(),
            "sixth client column must be horizontally reachable",
        )
        headers = [
            app.results_grid.get_child_at(column, 0).get_text()
            for column in range(8)
        ]
        self.assertEqual(
            headers,
            [
                "Device",
                "Pi",
                "Gentle Shell",
                "Hermes",
                "Token Bar",
                "OpenCode",
                "Rune",
                "Device result",
            ],
        )
        hexatron = [
            app.results_grid.get_child_at(column, 1).get_text()
            for column in range(8)
        ]
        self.assertIn("Hexatron", hexatron[0])
        self.assertEqual(hexatron[1], "Updated")
        self.assertEqual(hexatron[2], "Skipped — profile missing")
        self.assertEqual(hexatron[3], "Failed — corrupt .env")
        self.assertEqual(hexatron[4], "Failed — corrupt JSON")
        self.assertEqual(hexatron[5], "Skipped — profile missing")
        self.assertEqual(hexatron[6], "Skipped — profile missing")
        self.assertEqual(hexatron[7], "Partial — some clients skipped")
        windows = [
            app.results_grid.get_child_at(column, 2).get_text()
            for column in range(8)
        ]
        for column in range(1, 7):
            self.assertEqual(windows[column], "Skipped — not attempted")
        self.assertEqual(windows[7], "Failed — SSH failed")
        legion = [
            app.results_grid.get_child_at(column, 3).get_text()
            for column in range(8)
        ]
        self.assertIn("local update", legion[0])
        self.assertEqual(legion[1:], ["Updated"] * 7)
        unnamed = [
            app.results_grid.get_child_at(column, 4).get_text()
            for column in range(8)
        ]
        self.assertIn("Windows (.77) — 192.168.1.77", unnamed[0])
        self.assertNotIn("192.168.1.60", unnamed[0])
        self.assertEqual(unnamed[2], "Skipped — linked Pi profile missing")
        self.assertEqual(unnamed[4], "Skipped — profile missing")
        self.assertEqual(unnamed[5], "Skipped — profile missing")
        self.assertEqual(unnamed[6], "Skipped — profile missing")
        self.assertEqual(unnamed[7], "No profiles found")
        restart = app.result_restart.get_text()
        self.assertIn("restart", restart.lower())
        self.assertIn("Hermes gateway", restart)
        self.assertIn("Token Bar", restart)
        self.assertIn("OpenCode", restart)
        self.assertIn("Rune", restart)
        self.assertIn("new session", restart.lower())
        all_text = "\n".join(self.window_texts(app))
        self.assertNotIn("online", all_text.lower())
        self.assertNotIn(TOKENS["A"], all_text)
        app.select_all_check.clicked()
        drain_events()
        self.assertIn("No results yet", app.result_summary.get_text())
        self.assertEqual(app.results_grid.get_children(), [])

    def test_obsolete_preflight_reason_is_not_a_known_ui_status(self):
        store = FakeStore({"A": TOKENS["A"]})
        device = make_device(
            "unnamed",
            result="failed",
            reason="preflight_failed",
            address="192.168.1.77",
        )
        dispatch = FakeDispatch(report=make_report("failed", [device]))
        app, _ = self.make_app(store, dispatch)
        self.show(app)
        app.device_checks["unnamed"].set_active(True)
        drain_events()
        app.apply_button.clicked()
        drain_events()
        app.confirm_dialog.response(Gtk.ResponseType.OK)
        pump_until(self, lambda: not app.running, "obsolete reason render")
        cell = app.results_grid.get_child_at(7, 1).get_text()
        self.assertEqual(cell, "Failed — unknown reason")
        self.assertNotIn("preflight", "\n".join(self.window_texts(app)).lower())

    def test_dispatch_exception_and_invalid_report_leak_no_private_details(self):
        store = FakeStore({"A": TOKENS["A"]})
        dispatch = FakeDispatch(
            error=RuntimeError(
                "private /home/secret sk-leak token=" + TOKENS["A"]
            )
        )
        app, _ = self.make_app(store, dispatch)
        self.show(app)
        app.device_checks["hexatron"].set_active(True)
        drain_events()
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            app.apply_button.clicked()
            drain_events()
            app.confirm_dialog.response(Gtk.ResponseType.OK)
            pump_until(self, lambda: not app.running, "failed dispatch")
            text = "\n".join(self.window_texts(app))
            self.assertIn("Dispatch failed", app.result_summary.get_text())
            for fragment in (
                "private",
                "/home/secret",
                "RuntimeError",
                "sk-leak",
                TOKENS["A"],
            ):
                self.assertNotIn(fragment, text)
            self.assertEqual(out.getvalue(), "")
            self.assertEqual(err.getvalue(), "")

            dispatch.error = None
            dispatch.report = make_report("invalid_input", [])
            app.apply_button.clicked()
            drain_events()
            app.confirm_dialog.response(Gtk.ResponseType.OK)
            pump_until(self, lambda: not app.running, "invalid input render")
            self.assertIn("Invalid input", app.result_summary.get_text())
            self.assertNotIn("Complete", app.result_summary.get_text())

            dispatch.report = make_report(
                "failed", [make_device("windows", result="failed", reason="ssh_failed")]
            )
            app.apply_button.clicked()
            drain_events()
            app.confirm_dialog.response(Gtk.ResponseType.OK)
            pump_until(self, lambda: not app.running, "failed render")
            self.assertIn("Failed", app.result_summary.get_text())
            self.assertNotIn("Complete", app.result_summary.get_text())
            self.assertIn(
                "Failed — SSH failed",
                app.results_grid.get_child_at(7, 1).get_text(),
            )
            dispatch.report = {
                "result": ["hostile"],
                "devices": [
                    {
                        "id": "hexatron",
                        "clients": {
                            "pi": {"status": "failed", "reason": ["private"]}
                        },
                    }
                ],
            }
            app.apply_button.clicked()
            drain_events()
            app.confirm_dialog.response(Gtk.ResponseType.OK)
            pump_until(self, lambda: not app.running, "hostile render")
            self.assertIn("Dispatch failed", app.result_summary.get_text())
            self.assertNotIn("private", "\n".join(self.window_texts(app)))
            self.assertNotIn(TOKENS["A"], "\n".join(self.window_texts(app)))

    def test_keyring_store_uses_secret_service_only_and_sanitizes_failures(self):
        module = self.load_app()
        calls = []
        values = {"A": "old"}

        class FakeError(Exception):
            pass

        class FakeSecret:
            COLLECTION_DEFAULT = "default"
            fail_load = False
            fail_save = False
            store_ok = True

            class SchemaFlags:
                NONE = 0

            class SchemaAttributeType:
                STRING = 1

            class Schema:
                @staticmethod
                def new(name, flags, attrs):
                    calls.append(("schema", name, flags, dict(attrs)))
                    return "schema"

            @staticmethod
            def password_lookup_sync(schema, attrs, cancellable):
                calls.append(("lookup", schema, dict(attrs)))
                if FakeSecret.fail_load:
                    raise FakeError(
                        "locked by keyring token=sk-never-shown"
                    )
                return values.get(attrs["slot"])

            @staticmethod
            def password_store_sync(
                schema, attrs, collection, label, password, cancellable
            ):
                calls.append(
                    ("store", schema, dict(attrs), collection, label, password)
                )
                if FakeSecret.fail_save:
                    raise FakeError("keyring error token=sk-never-shown")
                if not FakeSecret.store_ok:
                    return False
                values[attrs["slot"]] = password
                return True

        with mock.patch.object(module, "_secret_module", return_value=FakeSecret):
            store = module.KeyringStore()
            self.assertEqual(store.load("A"), "old")
            self.assertIsNone(store.load("B"))
            store.save("B", TOKENS["B"])
            self.assertEqual(values["B"], TOKENS["B"])
            self.assertEqual(
                calls[0],
                ("schema", module.SECRET_SCHEMA_NAME, 0, {"slot": 1}),
            )
            lookups = [call for call in calls if call[0] == "lookup"]
            self.assertEqual(
                [call[2] for call in lookups], [{"slot": "A"}, {"slot": "B"}]
            )
            store_call = [call for call in calls if call[0] == "store"][0]
            self.assertEqual(store_call[2], {"slot": "B"})
            self.assertEqual(store_call[3], "default")
            self.assertNotIn(TOKENS["B"], store_call[4])

            FakeSecret.fail_load = True
            with self.assertRaises(module.KeyringError) as caught:
                store.load("A")
            self.assertEqual(caught.exception.reason, "locked")
            self.assertNotIn("sk-never-shown", str(caught.exception))
            FakeSecret.fail_load = False

            FakeSecret.fail_save = True
            with self.assertRaises(module.KeyringError) as caught:
                store.save("A", TOKENS["A"])
            self.assertEqual(caught.exception.reason, "unavailable")
            self.assertNotIn("sk-never-shown", str(caught.exception))
            self.assertNotIn(TOKENS["A"], str(caught.exception))
            FakeSecret.fail_save = False

            FakeSecret.store_ok = False
            with self.assertRaises(module.KeyringError) as caught:
                store.save("A", TOKENS["A"])
            self.assertEqual(caught.exception.reason, "failed")
            self.assertNotIn(TOKENS["A"], str(caught.exception))

    def test_dispatch_is_responsive_blocks_duplicates_and_renders_on_main_thread(self):
        store = FakeStore({"A": TOKENS["A"]})
        gate = threading.Event()
        returned = threading.Event()
        report = make_report(
            "updated", [make_device("hexatron"), make_device("windows")]
        )
        dispatch = FakeDispatch(report=report, gate=gate, returned=returned)
        app, _ = self.make_app(store, dispatch)
        self.show(app)
        app.device_checks["hexatron"].set_active(True)
        app.device_checks["windows"].set_active(True)
        app.username_entries["windows"].set_text("alice")
        drain_events()
        app.apply_button.clicked()
        drain_events()
        app.confirm_dialog.response(Gtk.ResponseType.OK)
        drain_events()
        pump_until(self, lambda: len(dispatch.calls) == 1, "worker start")
        self.assertTrue(app.running)
        for widget in (
            app.apply_button,
            app.save_button,
            app.token_entry,
            app.select_all_check,
            *app.device_checks.values(),
            *app.username_entries.values(),
            *app.slot_radios.values(),
        ):
            self.assertFalse(widget.get_sensitive())
        self.assertIn("Updating 2 selected device(s)", app.result_summary.get_text())
        flag = []
        GLib.idle_add(lambda: (flag.append(True), False)[1])
        pump_until(self, lambda: flag, "idle callback while worker blocked")
        app.apply_button.clicked()
        app.save_button.clicked()
        app.select_all_check.clicked()
        app.device_checks["mac-mini"].set_active(True)
        app.slot_radios["B"].set_active(True)
        app.username_entries["windows"].set_text("mallory")
        drain_events()
        self.assertEqual(len(dispatch.calls), 1)
        self.assertEqual(store.save_attempts, [])
        self.assertIsNone(app.confirm_dialog)
        self.assertFalse(app.device_checks["mac-mini"].get_active())
        self.assertTrue(app.device_checks["hexatron"].get_active())
        self.assertTrue(app.slot_radios["A"].get_active())
        self.assertEqual(app.username_entries["windows"].get_text(), "alice")
        gate.set()
        self.assertTrue(returned.wait(5), "worker did not return")
        self.assertTrue(app.running)
        self.assertIn("Updating 2 selected device(s)", app.result_summary.get_text())
        pump_until(self, lambda: not app.running, "main-thread completion")
        self.assertIn("Complete", app.result_summary.get_text())
        self.assertEqual(dispatch.calls[0]["usernames"], {"windows": "alice"})
        self.assertTrue(app.apply_button.get_sensitive())
        self.assertTrue(app.device_checks["hexatron"].get_sensitive())

    def test_integrated_real_fleet_fake_ssh_updates_synthetic_homes_and_a_to_b(self):
        base = self.base
        fakebin = base / "bin"
        fakebin.mkdir()
        ssh = fakebin / "ssh"
        ssh.write_text(FAKE_SSH.replace("__PYTHON__", sys.executable), encoding="utf-8")
        ssh.chmod(0o755)
        log_path = base / "ssh-log.jsonl"
        config_path = base / "fake-ssh.json"
        homes = {}
        for address, slug in (
            ("192.168.1.31", "hexatron"),
            ("192.168.1.42", "windows-42"),
            ("192.168.1.17", "mac-mini"),
            ("192.168.1.77", "windows-77"),
            ("192.168.1.97", "macbook-neo"),
        ):
            home = base / "hosts" / slug
            home.mkdir(parents=True, exist_ok=True)
            homes[address] = str(home)
        local_home = base / "legion-local"
        local_home.mkdir()
        config_path.write_text(json.dumps({"homes": homes}), encoding="utf-8")

        def make_profiles(home, old):
            home = Path(home)
            pi = home / ".pi" / "agent" / "auth.json"
            pi.parent.mkdir(parents=True, exist_ok=True)
            pi.write_text(
                json.dumps(
                    {
                        "anthropic": {"type": "api_key", "key": "keep-pi"},
                        "opencode-go": {"type": "api_key", "key": old},
                    }
                ),
                encoding="utf-8",
            )
            gentle = home / ".gentle-shell" / "agent" / "auth.json"
            gentle.parent.mkdir(parents=True, exist_ok=True)
            gentle.write_text(
                json.dumps(
                    {
                        "openai": {"type": "api_key", "key": "keep-gentle"},
                        "opencode-go": {"type": "api_key", "key": old},
                    }
                ),
                encoding="utf-8",
            )
            hermes = home / ".hermes" / ".env"
            hermes.parent.mkdir(parents=True, exist_ok=True)
            hermes.write_text(
                f"OPENCODE_ZEN_API_KEY=keep-zen\nOPENCODE_GO_API_KEY={old}\nKEEP=1\n",
                encoding="utf-8",
            )
            token_bar = home / ".config" / "token-bar" / "credentials.json"
            token_bar.parent.mkdir(parents=True, exist_ok=True)
            token_bar.write_text(
                json.dumps(
                    {
                        "theme": "dark",
                        "opencodeGoKey": old,
                    },
                    indent=2,
                ),
                encoding="utf-8",
            )
            opencode = home / ".local" / "share" / "opencode" / "auth.json"
            opencode.parent.mkdir(parents=True, exist_ok=True)
            opencode.write_text(
                json.dumps(
                    {
                        "anthropic": {"type": "api", "key": "keep-opencode"},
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

        def key_for(home):
            home = Path(home)
            pi = json.loads(
                (home / ".pi" / "agent" / "auth.json").read_text(encoding="utf-8")
            )
            gentle = json.loads(
                (home / ".gentle-shell" / "agent" / "auth.json").read_text(
                    encoding="utf-8"
                )
            )
            hermes = (home / ".hermes" / ".env").read_text(encoding="utf-8")
            token_bar = json.loads(
                (home / ".config" / "token-bar" / "credentials.json").read_text(
                    encoding="utf-8"
                )
            )
            opencode = json.loads(
                (home / ".local" / "share" / "opencode" / "auth.json").read_text(
                    encoding="utf-8"
                )
            )
            return (
                pi["opencode-go"]["key"],
                gentle["opencode-go"]["key"],
                hermes,
                token_bar,
                opencode,
            )

        remote_homes = [Path(homes[a]) for a in (
            "192.168.1.31",
            "192.168.1.42",
            "192.168.1.17",
            "192.168.1.77",
            "192.168.1.97",
        )]
        for home in remote_homes + [local_home]:
            make_profiles(home, "old-key")
        module = self.load_app()
        fleet = module.fleet
        store = FakeStore({"A": TOKENS["A"], "B": TOKENS["B"]})
        dispatch = functools.partial(
            fleet.dispatch,
            local_home=str(local_home),
            local_addresses=("192.168.1.149",),
        )
        expected_targets = (
            "Hexatron — 192.168.1.31",
            "Windows — 192.168.1.42",
            "Mac mini — 192.168.1.17",
            "Legion — 192.168.1.149",
            "Windows (.77) — 192.168.1.77",
            "MacBook Neo — 192.168.1.97",
        )
        expected_device_cells = [
            "Hexatron — 192.168.1.31 — SSH at 192.168.1.31",
            "Windows — 192.168.1.42 — SSH at 192.168.1.42",
            "Mac mini — 192.168.1.17 — SSH at 192.168.1.17",
            "Legion — 192.168.1.149 — local update",
            "Windows (.77) — 192.168.1.77 — SSH at 192.168.1.77",
            "MacBook Neo — 192.168.1.97 — SSH at 192.168.1.97",
        ]
        expected_remote = (
            "192.168.1.31",
            "192.168.1.42",
            "192.168.1.17",
            "192.168.1.77",
            "192.168.1.97",
        )

        def assert_all_homes(token):
            for home in remote_homes + [local_home]:
                pi_key, gentle_key, hermes, token_bar, opencode = key_for(home)
                self.assertEqual(pi_key, token)
                self.assertEqual(gentle_key, token)
                self.assertIn(f"OPENCODE_GO_API_KEY={token}\n", hermes)
                self.assertIn("OPENCODE_ZEN_API_KEY=keep-zen\n", hermes)
                self.assertEqual(token_bar["theme"], "dark")
                self.assertEqual(token_bar["opencodeGoKey"], token)
                self.assertEqual(
                    opencode["opencode-go"],
                    {
                        "type": "api",
                        "key": token,
                        "metadata": {"account": "shared"},
                    },
                )
                self.assertEqual(
                    opencode["anthropic"],
                    {"type": "api", "key": "keep-opencode"},
                )

        def load_entries():
            return [
                json.loads(line)
                for line in log_path.read_text(encoding="utf-8").splitlines()
            ]

        def assert_ssh_batch(batch, destinations):
            self.assertEqual(
                [(e["destination"], e["kind"], e["host_key_alias"]) for e in batch],
                [(address, "dispatch", None) for address in destinations],
            )
            for entry in batch:
                command = entry["remote_command"]
                if entry["destination"] in ("192.168.1.42", "192.168.1.77"):
                    self.assertTrue(command.startswith('py -3 -B -I -c "'))
                else:
                    self.assertTrue(command.startswith("python3 -B -I -c '"))
                self.assertFalse(entry["token_in_argv"] or entry["token_in_env"])
                self.assertNotIn("192.168.1.60", entry["destination"])

        def assert_six_updated(app):
            self.assertEqual(
                [
                    app.results_grid.get_child_at(0, row).get_text()
                    for row in range(1, 7)
                ],
                expected_device_cells,
            )
            for row in range(1, 7):
                for column in range(1, 6):
                    self.assertEqual(
                        app.results_grid.get_child_at(column, row).get_text(),
                        "Updated",
                    )
                self.assertEqual(
                    app.results_grid.get_child_at(6, row).get_text(),
                    "Skipped — profile missing",
                )
                self.assertEqual(
                    app.results_grid.get_child_at(7, row).get_text(),
                    "Partial — some clients skipped",
                )

        with mock.patch.dict(
            os.environ,
            {
                "PATH": str(fakebin) + os.pathsep + os.environ.get("PATH", ""),
                "FAKE_SSH_CONFIG": str(config_path),
                "FAKE_SSH_LOG": str(log_path),
                "SSH_AUTH_SOCK": str(base / "no-ssh-agent.sock"),
            },
        ):
            app, _ = self.make_app(store, dispatch)
            self.show(app)
            app.select_all_check.clicked()
            drain_events()
            self.assertIn(
                "Ready to apply slot A to 6 selected device(s)",
                app.apply_hint.get_text(),
            )
            app.apply_button.clicked()
            drain_events()
            dialog_text = "\n".join(collect_label_texts(app.confirm_dialog))
            self.assertIn("Selected targets (6):", dialog_text)
            for target in expected_targets:
                self.assertIn(target, dialog_text)
            self.assertNotIn("192.168.1.60", dialog_text)
            app.confirm_dialog.response(Gtk.ResponseType.OK)
            pump_until(self, lambda: not app.running, "real fleet A full dispatch")
            self.assertIn("Partial", app.result_summary.get_text())
            self.assertNotIn("Complete", app.result_summary.get_text())
            self.assertIn("open rune", app.result_detail.get_text().lower())
            assert_six_updated(app)
            entries = load_entries()
            self.assertEqual(len(entries), 5)
            assert_ssh_batch(entries, expected_remote)
            assert_all_homes(TOKENS["A"])

            app.slot_radios["B"].set_active(True)
            drain_events()
            app.apply_button.clicked()
            drain_events()
            dialog_text = "\n".join(collect_label_texts(app.confirm_dialog))
            self.assertIn("slot B", dialog_text)
            for target in expected_targets:
                self.assertIn(target, dialog_text)
            app.confirm_dialog.response(Gtk.ResponseType.OK)
            pump_until(self, lambda: not app.running, "real fleet B full dispatch")
            self.assertIn("Partial", app.result_summary.get_text())
            self.assertNotIn("Complete", app.result_summary.get_text())
            assert_six_updated(app)
            entries = load_entries()
            self.assertEqual(len(entries), 10)
            assert_ssh_batch(entries[5:], expected_remote)
            assert_all_homes(TOKENS["B"])

            app.slot_radios["A"].set_active(True)
            app.select_all_check.clicked()
            drain_events()
            app.device_checks["windows"].set_active(True)
            app.device_checks["legion"].set_active(True)
            drain_events()
            app.apply_button.clicked()
            drain_events()
            joined = "\n".join(collect_label_texts(app.confirm_dialog))
            self.assertIn("slot A", joined)
            self.assertIn("Windows — 192.168.1.42", joined)
            self.assertNotIn("Windows (.77)", joined)
            self.assertNotIn("MacBook Neo", joined)
            app.confirm_dialog.response(Gtk.ResponseType.OK)
            pump_until(self, lambda: not app.running, "real fleet subset dispatch")
            self.assertIn("Partial", app.result_summary.get_text())
            self.assertNotIn("Complete", app.result_summary.get_text())
            for home in (Path(homes["192.168.1.42"]), local_home):
                pi_key, gentle_key, hermes, token_bar, opencode = key_for(home)
                self.assertEqual(pi_key, TOKENS["A"])
                self.assertEqual(gentle_key, TOKENS["A"])
                self.assertIn(f"OPENCODE_GO_API_KEY={TOKENS['A']}\n", hermes)
                self.assertEqual(token_bar["opencodeGoKey"], TOKENS["A"])
                self.assertEqual(
                    opencode["opencode-go"]["key"], TOKENS["A"]
                )
            for address in (
                "192.168.1.31",
                "192.168.1.17",
                "192.168.1.77",
                "192.168.1.97",
            ):
                pi_key, gentle_key, hermes, token_bar, opencode = key_for(
                    Path(homes[address])
                )
                self.assertEqual(pi_key, TOKENS["B"])
                self.assertEqual(gentle_key, TOKENS["B"])
                self.assertIn(f"OPENCODE_GO_API_KEY={TOKENS['B']}\n", hermes)
                self.assertEqual(token_bar["opencodeGoKey"], TOKENS["B"])
                self.assertEqual(
                    opencode["opencode-go"]["key"], TOKENS["B"]
                )
            entries = load_entries()
            self.assertEqual(len(entries), 11)
            self.assertEqual(entries[-1]["destination"], "192.168.1.42")
            log_text = log_path.read_text(encoding="utf-8")
            self.assertNotIn(TOKENS["A"], log_text)
            self.assertNotIn(TOKENS["B"], log_text)
            self.assertNotIn("192.168.1.60", log_text)

    def test_windows_77_username_prefill_is_seeded_only_on_unnamed_and_stays_editable_without_dispatch(self):
        dispatch = FakeDispatch()
        app, _ = self.make_app(FakeStore(), dispatch)
        self.show(app)
        self.assertEqual(len(app.username_entries), 6)
        for device_id in ALL_IDS:
            entry = app.username_entries[device_id]
            self.assertTrue(entry.get_visible())
            self.assertTrue(entry.get_sensitive())
            self.assertTrue(entry.get_editable())
            expected = "stramonium" if device_id == "unnamed" else ""
            self.assertEqual(entry.get_text(), expected, device_id)
        self.assertFalse(any(check.get_active() for check in app.device_checks.values()))
        self.assertIsNone(app.confirm_dialog)
        self.assertEqual(dispatch.calls, [])

    def test_windows_77_prefill_is_confirmed_and_dispatched_only_when_selected(self):
        store = FakeStore({"A": TOKENS["A"]})
        dispatch = FakeDispatch(
            report=make_report(
                "updated", [make_device("windows"), make_device("unnamed")]
            )
        )
        app, _ = self.make_app(store, dispatch)
        self.show(app)
        app.device_checks["windows"].set_active(True)
        drain_events()
        app.apply_button.clicked()
        drain_events()
        joined = "\n".join(collect_label_texts(app.confirm_dialog))
        self.assertIn("Windows — 192.168.1.42 (SSH; default user)", joined)
        self.assertNotIn("Windows (.77)", joined)
        self.assertNotIn("stramonium", joined)
        self.assertEqual(dispatch.calls, [])
        app.confirm_dialog.response(Gtk.ResponseType.OK)
        pump_until(self, lambda: not app.running, "windows 42 dispatch")
        self.assertEqual(len(dispatch.calls), 1)
        self.assertEqual(dispatch.calls[0]["selection"], ["windows"])
        self.assertEqual(dispatch.calls[0]["usernames"], {})
        self.assertEqual(app.username_entries["unnamed"].get_text(), "stramonium")

        app.device_checks["windows"].set_active(False)
        app.device_checks["unnamed"].set_active(True)
        drain_events()
        app.apply_button.clicked()
        drain_events()
        joined = "\n".join(collect_label_texts(app.confirm_dialog))
        self.assertIn(
            "Windows (.77) — 192.168.1.77 (SSH username: stramonium)", joined
        )
        self.assertNotIn("Windows — 192.168.1.42", joined)
        self.assertEqual(len(dispatch.calls), 1)
        app.confirm_dialog.response(Gtk.ResponseType.OK)
        pump_until(self, lambda: not app.running, "windows 77 dispatch")
        self.assertEqual(len(dispatch.calls), 2)
        self.assertEqual(dispatch.calls[1]["selection"], ["unnamed"])
        self.assertEqual(dispatch.calls[1]["usernames"], {"unnamed": "stramonium"})

    def test_windows_77_manual_edit_and_clear_replace_prefill_without_fallback(self):
        store = FakeStore({"A": TOKENS["A"]})
        dispatch = FakeDispatch(
            report=make_report("updated", [make_device("unnamed")])
        )
        app, _ = self.make_app(store, dispatch)
        self.show(app)
        app.device_checks["unnamed"].set_active(True)
        drain_events()
        self.assertEqual(app.username_entries["unnamed"].get_text(), "stramonium")

        app.username_entries["unnamed"].set_text("alice")
        drain_events()
        app.apply_button.clicked()
        drain_events()
        joined = "\n".join(collect_label_texts(app.confirm_dialog))
        self.assertIn("Windows (.77) — 192.168.1.77 (SSH username: alice)", joined)
        self.assertNotIn("stramonium", joined)
        app.confirm_dialog.response(Gtk.ResponseType.OK)
        pump_until(self, lambda: not app.running, "edited dispatch")
        self.assertEqual(dispatch.calls[0]["usernames"], {"unnamed": "alice"})

        app.username_entries["unnamed"].set_text("")
        drain_events()
        app.apply_button.clicked()
        drain_events()
        joined = "\n".join(collect_label_texts(app.confirm_dialog))
        self.assertIn("Windows (.77) — 192.168.1.77 (SSH; default user)", joined)
        self.assertNotIn("stramonium", joined)
        app.confirm_dialog.response(Gtk.ResponseType.OK)
        pump_until(self, lambda: not app.running, "cleared dispatch")
        self.assertEqual(dispatch.calls[1]["usernames"], {})
        self.assertEqual(app.username_entries["unnamed"].get_text(), "")

        app.username_entries["unnamed"].set_text("   ")
        drain_events()
        app.apply_button.clicked()
        drain_events()
        joined = "\n".join(collect_label_texts(app.confirm_dialog))
        self.assertIn("(SSH; default user)", joined)
        self.assertNotIn("stramonium", joined)
        app.confirm_dialog.response(Gtk.ResponseType.OK)
        pump_until(self, lambda: not app.running, "whitespace dispatch")
        self.assertEqual(dispatch.calls[2]["usernames"], {})

    def test_windows_77_prefill_edit_and_clear_survive_selection_reload_and_cancel(self):
        store = FakeStore({"A": TOKENS["A"], "B": TOKENS["B"]})
        dispatch = FakeDispatch()
        app, _ = self.make_app(store, dispatch)
        self.show(app)
        app.device_checks["unnamed"].set_active(True)
        app.device_checks["windows"].set_active(True)
        drain_events()

        app.apply_button.clicked()
        drain_events()
        app.confirm_dialog.response(Gtk.ResponseType.CANCEL)
        drain_events()
        self.assertEqual(app.username_entries["unnamed"].get_text(), "stramonium")
        self.assertEqual(dispatch.calls, [])

        app.username_entries["unnamed"].set_text("alice")
        app.device_checks["windows"].set_active(False)
        app.device_checks["windows"].set_active(True)
        drain_events()
        app.slot_radios["B"].set_active(True)
        drain_events()
        app.retry_button.clicked()
        drain_events()
        self.assertEqual(app.username_entries["unnamed"].get_text(), "alice")
        self.assertEqual(app.slot_state_labels["A"].get_text(), "Saved in keyring")
        app.apply_button.clicked()
        drain_events()
        joined = "\n".join(collect_label_texts(app.confirm_dialog))
        self.assertIn("SSH username: alice", joined)
        app.confirm_dialog.response(Gtk.ResponseType.CANCEL)
        drain_events()
        self.assertEqual(app.username_entries["unnamed"].get_text(), "alice")
        self.assertEqual(dispatch.calls, [])

        app.username_entries["unnamed"].set_text("")
        drain_events()
        app.device_checks["windows"].set_active(False)
        app.device_checks["windows"].set_active(True)
        drain_events()
        app.retry_button.clicked()
        drain_events()
        app.slot_radios["A"].set_active(True)
        drain_events()
        self.assertEqual(app.username_entries["unnamed"].get_text(), "")
        app.apply_button.clicked()
        drain_events()
        joined = "\n".join(collect_label_texts(app.confirm_dialog))
        self.assertIn("Windows (.77) — 192.168.1.77 (SSH; default user)", joined)
        self.assertNotIn("stramonium", joined)
        app.confirm_dialog.response(Gtk.ResponseType.CANCEL)
        drain_events()
        self.assertEqual(app.username_entries["unnamed"].get_text(), "")
        self.assertEqual(dispatch.calls, [])


if __name__ == "__main__":
    unittest.main()
