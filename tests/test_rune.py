"""Behavior tests for the Rune adapter in receiver.py using synthetic state."""

import base64
import hashlib
from http.server import BaseHTTPRequestHandler, HTTPServer
import importlib.util
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
RECEIVER = ROOT / "receiver.py"
LABEL = "OpenCode Go Switcher"
ID_DOMAIN = b"opencode-go-switcher:rune:v1\0"
PASSWORD = "synthetic-service-password"
PID = os.getpid()
VERSION = "2.0.0-synthetic"
_MISSING = object()
_CHILD_LISTENER = """
import json, socket, sys
pid, version = int(sys.argv[1]), sys.argv[2]
s = socket.socket(); s.bind(("127.0.0.1", 0)); s.listen(1)
print(s.getsockname()[1], flush=True)
c, _ = s.accept(); c.settimeout(5); data = c.recv(4096)
print(len(data), flush=True)
if data:
    body = json.dumps({"data": {"pid": pid, "version": version}}).encode()
    c.sendall(b"HTTP/1.1 200 OK\\r\\nContent-Length: " + str(len(body)).encode() + b"\\r\\n\\r\\n" + body)
c.close(); s.close()
"""


def credential_id(token):
    digest = hashlib.sha256(ID_DOMAIN + token.encode("ascii")).hexdigest()
    return "cred_ogs_" + digest


def credential(ident, label, key, active=False):
    return {
        "id": ident,
        "integrationID": "opencode-go",
        "label": label,
        "value": {"type": "key", "key": key},
        "method": "key",
        "active": active,
    }


class FakeService:
    def __init__(self, password=PASSWORD, pid=PID, version=VERSION):
        self.password, self.pid, self.version = password, pid, version
        self.integration_exists = True
        self.credentials = []
        self.requests = []
        self.tcp_connections = 0
        self.close_after_request = False
        self.info_override = self.integration_override = None
        self.missing_override = None
        self.create_override = self.activate_override = None
        self.after_activate = None

    def respond(self, method, path, body, headers):
        expected = "Basic " + base64.b64encode(
            ("opencode:" + self.password).encode("utf-8")
        ).decode("ascii")
        if headers.get("Authorization") != expected:
            return 401, {"name": "Unauthorized", "data": {}}
        if method == "GET" and path == "/api/info":
            if self.info_override is not None:
                return self.info_override
            return 200, {"data": {"pid": self.pid, "version": self.version}}
        if method == "GET" and path == "/api/integration/opencode-go":
            if not self.integration_exists and self.missing_override is not None:
                return 404, self.missing_override
            if self.integration_override is not None:
                return self.integration_override
            if not self.integration_exists:
                return 404, {"name": "IntegrationNotFoundError",
                             "data": {"integrationID": "opencode-go"}}
            return 200, {"data": {"id": "opencode-go", "connections": [
                {"type": "credential", "id": item["id"], "method": "key",
                 "label": item["label"]} for item in self.credentials
            ]}}
        if method == "POST" and path == "/api/credential":
            if self.create_override is not None:
                return self.create_override
            payload = json.loads(body.decode("utf-8"))
            if any(item["id"] == payload["id"] for item in self.credentials):
                return 409, {"name": "ConflictError", "data": {}}
            item = credential(payload["id"], payload["label"],
                              payload["value"]["key"], payload["activate"])
            self.credentials.insert(0 if payload["activate"] else len(self.credentials), item)
            self.integration_exists = True
            return 200, {"data": {
                "id": item["id"], "integrationID": item["integrationID"],
                "label": item["label"], "active": item["active"],
                "value": item["value"],
            }}
        if method == "POST" and path.startswith("/api/credential/") and path.endswith("/activate"):
            if self.activate_override is not None:
                return self.activate_override
            wanted = path[len("/api/credential/"):-len("/activate")]
            for index, item in enumerate(self.credentials):
                if item["id"] == wanted:
                    self.credentials.insert(0, self.credentials.pop(index))
                    if self.after_activate is not None:
                        self.after_activate(self)
                    return 204, None
            return 404, {"name": "NotFoundError", "data": {}}
        return 404, {"name": "NotFoundError", "data": {}}


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def setup(self):
        super().setup()
        self.server.service.tcp_connections += 1

    def log_message(self, *_args):
        pass

    def _handle(self):
        length = int(self.headers.get("Content-Length", "0") or "0")
        body = self.rfile.read(length) if length else b""
        service = self.server.service
        service.requests.append((self.command, self.path, body, dict(self.headers)))
        status, payload = service.respond(self.command, self.path, body, self.headers)
        if service.close_after_request:
            self.close_connection = True
        if isinstance(payload, bytes):
            data = payload
        else:
            data = b"" if payload is None else json.dumps(payload).encode("utf-8")
        self.send_response(status)
        if status != 204:
            self.send_header("Content-Type", "application/json")
        self.send_header("Connection", "close" if service.close_after_request else "keep-alive")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if data:
            self.wfile.write(data)
            self.wfile.flush()

    do_GET = do_POST = _handle


class _IPv6HTTPServer(HTTPServer):
    address_family = socket.AF_INET6


class RuneAdapterTest(unittest.TestCase):
    def setUp(self):
        self._temp = tempfile.TemporaryDirectory(prefix="ogs-rune-")
        self.addCleanup(self._temp.cleanup)
        self.base = Path(self._temp.name)
        self.home = self.base / "home"
        self.home.mkdir()
        self.scratch = self.base / "tmp"
        self.scratch.mkdir()
        self.env_patch = mock.patch.dict(os.environ, {
            "HOME": str(self.home), "USERPROFILE": str(self.home),
            "XDG_STATE_HOME": str(self.base / "xdg-state"),
            "TMPDIR": str(self.scratch), "LC_ALL": "C", "TZ": "UTC",
        }, clear=True)
        self.env_patch.start()
        self.addCleanup(self.env_patch.stop)

    def load_receiver(self):
        spec = importlib.util.spec_from_file_location("receiver_rune_test", RECEIVER)
        self.assertIsNotNone(spec)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def start_service(self, service=None, ipv6=False, defer_accept=False):
        service = service or FakeService()
        server_cls = _IPv6HTTPServer if ipv6 else HTTPServer
        server = server_cls(("::1" if ipv6 else "127.0.0.1", 0), _Handler)
        if defer_accept:
            server.socket.setsockopt(socket.IPPROTO_TCP, socket.TCP_DEFER_ACCEPT, 1)
        server.service = service
        thread = threading.Thread(target=server.serve_forever,
                                  kwargs={"poll_interval": 0.01}, daemon=True)
        thread.start()

        def stop():
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)

        self.addCleanup(stop)
        return service, server.server_address[1]

    def write_registration(self, payload, *, mode=0o600, state_root=None, home=None):
        directory = Path(state_root or ((home or self.home) / ".local" / "state")) / "opencode"
        directory.mkdir(parents=True, exist_ok=True)
        path = directory / "service.json"
        if isinstance(payload, bytes):
            path.write_bytes(payload)
        else:
            path.write_text(json.dumps(payload), encoding="utf-8")
        if os.name == "posix":
            os.chmod(path, mode)
        return path

    def registration(self, port, **overrides):
        data = {"id": "synthetic-service-id", "password": PASSWORD,
                "pid": PID, "version": VERSION,
                "url": f"http://127.0.0.1:{port}"}
        data.update(overrides)
        for key, value in overrides.items():
            if value is _MISSING:
                data.pop(key, None)
        return data

    def assert_result(self, result, status, reason, *secrets):
        self.assertEqual(set(result), {"status", "reason"})
        self.assertEqual(result, {"status": status, "reason": reason})
        dumped = json.dumps(result)
        for secret in secrets:
            self.assertNotIn(str(secret), dumped)

    # -- no service, input validation, and unsafe registrations ---------

    def test_missing_registration_is_skipped_and_invalid_token_does_no_io(self):
        receiver = self.load_receiver()
        self.assert_result(receiver.apply_rune(self.home, "sk-synthetic-valid"),
                           "skipped", "profile_missing")
        service, port = self.start_service()
        self.write_registration(self.registration(port, password=service.password))
        service.requests.clear()
        token = "bad token"
        self.assert_result(receiver.apply_rune(self.home, token),
                           "skipped", "not_attempted", token)
        self.assertEqual(service.requests, [])
        self.assertEqual(service.tcp_connections, 0)

    def test_invalid_registrations_are_refused_without_connecting(self):
        receiver = self.load_receiver()
        service, port = self.start_service()
        base = self.registration(port, password=service.password)
        bad_fields = [
            ("remote", {"url": "http://192.0.2.1:4242"}),
            ("hostname", {"url": f"http://localhost:{port}"}),
            ("userinfo", {"url": f"http://user@127.0.0.1:{port}"}),
            ("path", {"url": f"http://127.0.0.1:{port}/api"}),
            ("query", {"url": f"http://127.0.0.1:{port}?x=1"}),
            ("fragment", {"url": f"http://127.0.0.1:{port}#x"}),
            ("https", {"url": f"https://127.0.0.1:{port}"}),
            ("ipv6-zone", {"url": f"http://[::1%lo]:{port}"}),
            ("port-zero", {"url": "http://127.0.0.1:0"}),
            ("port-high", {"url": "http://127.0.0.1:65536"}),
            ("password-empty", {"password": ""}),
            ("password-newline", {"password": "bad\nsecret"}),
            ("pid-zero", {"pid": 0}),
            ("pid-bool", {"pid": True}),
            ("pid-string", {"pid": "42"}),
            ("version-missing", {"version": _MISSING}),
            ("version-empty", {"version": ""}),
            ("id-invalid", {"id": 7}),
            ("url-missing", {"url": _MISSING}),
        ]
        for name, changes in bad_fields:
            with self.subTest(name=name):
                home = self.base / f"bad-{name}"
                home.mkdir()
                payload = dict(base)
                for key, value in changes.items():
                    if value is _MISSING:
                        payload.pop(key, None)
                    else:
                        payload[key] = value
                self.write_registration(payload, home=home)
                self.assert_result(receiver.apply_rune(home, "sk-synthetic-valid"),
                                   "failed", "invalid_service_registration",
                                   service.password, str(port))
        self.assertEqual(service.requests, [])
        self.assertEqual(service.tcp_connections, 0)

    def test_corrupt_oversized_symlinked_and_nonprivate_registrations_fail(self):
        receiver = self.load_receiver()
        service, port = self.start_service()
        valid = self.registration(port, password=service.password)
        cases = [
            ("malformed", b"{broken", 0o600, "corrupt_json"),
            ("duplicate", b'{"pid":1,"pid":2}', 0o600, "corrupt_json"),
            ("non-object", b"[]", 0o600, "corrupt_json"),
            ("too-large", b"{" + b"a" * (2 * 1024 * 1024) + b"}", 0o600, "file_too_large"),
        ]
        for name, raw, mode, reason in cases:
            with self.subTest(name=name):
                home = self.base / f"reg-{name}"
                home.mkdir()
                self.write_registration(raw, mode=mode, home=home)
                self.assert_result(receiver.apply_rune(home, "sk-synthetic-valid"),
                                   "failed", reason)
        if os.name == "posix":
            home = self.base / "reg-mode"
            home.mkdir()
            self.write_registration(valid, mode=0o644, home=home)
            self.assert_result(receiver.apply_rune(home, "sk-synthetic-valid"),
                               "failed", "unsafe_service_registration")
            home = self.base / "reg-link"
            home.mkdir()
            outside = self.base / "outside-registration.json"
            outside.write_text(json.dumps(valid), encoding="utf-8")
            os.chmod(outside, 0o600)
            directory = home / ".local" / "state" / "opencode"
            directory.mkdir(parents=True)
            os.symlink(outside, directory / "service.json")
            self.assert_result(receiver.apply_rune(home, "sk-synthetic-valid"),
                               "failed", "symlink_refused")
            home = self.base / "reg-dir-link"
            home.mkdir()
            (home / ".local" / "state").mkdir(parents=True)
            os.symlink(self.base, home / ".local" / "state" / "opencode")
            self.assert_result(receiver.apply_rune(home, "sk-synthetic-valid"),
                               "failed", "symlink_refused")
        home = self.base / "reg-nonregular"
        home.mkdir()
        directory = home / ".local" / "state" / "opencode"
        directory.mkdir(parents=True)
        (directory / "service.json").mkdir()
        self.assert_result(receiver.apply_rune(home, "sk-synthetic-valid"),
                           "failed", "not_regular_file")
        self.assertEqual(service.requests, [])
        self.assertEqual(service.tcp_connections, 0)

    # -- live synthetic service and info verification -------------------

    def test_info_mismatch_malformed_or_unavailable_fails_before_token(self):
        receiver = self.load_receiver()
        token = "sk-synthetic-secret-token"
        cases = [
            ("pid", {"info_override": (200, {"data": {"pid": PID + 1, "version": VERSION}})}, "service_mismatch"),
            ("version", {"info_override": (200, {"data": {"pid": PID, "version": "9.9.9"}})}, "service_mismatch"),
            ("malformed", {"info_override": (200, {"data": []})}, "service_protocol_error"),
            ("auth", {}, "service_unavailable"),
        ]
        for name, attrs, reason in cases:
            with self.subTest(name=name):
                service = FakeService()
                if name == "auth":
                    service.password = "different-synthetic-password"
                for key, value in attrs.items():
                    setattr(service, key, value)
                service, port = self.start_service(service)
                home = self.base / f"info-{name}"
                home.mkdir()
                self.write_registration(self.registration(port, password=PASSWORD), home=home)
                self.assert_result(receiver.apply_rune(home, token), "failed", reason,
                                   token, PASSWORD, str(port), str(home))
                self.assertEqual([(r[0], r[1]) for r in service.requests],
                                 [("GET", "/api/info")])
                self.assertNotIn(token.encode(), service.requests[0][2])
                self.assertEqual(service.credentials, [])

    def test_toggle_a_b_a_is_idempotent_and_preserves_unrelated_accounts(self):
        receiver = self.load_receiver()
        unrelated = credential("cred_other_synthetic", "Unrelated Synthetic Account",
                               "unrelated-synthetic-key", True)
        service = FakeService()
        service.credentials = [unrelated]
        service, port = self.start_service(service)
        self.write_registration(self.registration(port, password=PASSWORD))
        token_a, token_b = "sk-synthetic-rune-A", "sk-synthetic-rune-B"
        id_a, id_b = credential_id(token_a), credential_id(token_b)

        self.assert_result(receiver.apply_rune(self.home, token_a), "updated", "updated",
                           token_a, PASSWORD, id_a)
        self.assertEqual([item["id"] for item in service.credentials],
                         [id_a, "cred_other_synthetic"])
        self.assertEqual(service.credentials[1], unrelated)
        self.assertEqual([(r[0], r[1]) for r in service.requests], [
            ("GET", "/api/info"), ("GET", "/api/integration/opencode-go"),
            ("POST", "/api/credential"), ("GET", "/api/integration/opencode-go"),
        ])
        self.assertEqual(json.loads(service.requests[2][2].decode("utf-8")), {
            "id": id_a, "integrationID": "opencode-go", "label": LABEL,
            "value": {"type": "key", "key": token_a}, "activate": True,
        })

        self.assert_result(receiver.apply_rune(self.home, token_b), "updated", "updated",
                           token_b, id_b)
        self.assertEqual([item["id"] for item in service.credentials],
                         [id_b, id_a, "cred_other_synthetic"])
        self.assertEqual(len([r for r in service.requests
                              if r[0] == "POST" and r[1] == "/api/credential"]), 2)

        service.requests.clear()
        self.assert_result(receiver.apply_rune(self.home, token_a), "updated", "updated", token_a)
        self.assertEqual([item["id"] for item in service.credentials],
                         [id_a, id_b, "cred_other_synthetic"])
        self.assertEqual(service.credentials[2], unrelated)
        self.assertEqual([(r[0], r[1]) for r in service.requests], [
            ("GET", "/api/info"), ("GET", "/api/integration/opencode-go"),
            ("POST", f"/api/credential/{id_a}/activate"),
            ("GET", "/api/integration/opencode-go"),
        ])
        self.assertEqual(service.requests[2][2], b"")

        service.requests.clear()
        service.tcp_connections = 0
        self.assert_result(receiver.apply_rune(self.home, token_a), "updated", "updated", token_a)
        self.assertEqual([(r[0], r[1]) for r in service.requests],
                         [("GET", "/api/info"), ("GET", "/api/integration/opencode-go")])
        self.assertEqual(service.tcp_connections, 1)
        self.assertEqual(service.credentials[2], unrelated)

    def test_first_launch_integration_not_found_is_only_accepted_for_opencode_go(self):
        receiver = self.load_receiver()
        token = "sk-synthetic-first-launch"
        service = FakeService()
        service.integration_exists = False
        service, port = self.start_service(service)
        self.write_registration(self.registration(port, password=PASSWORD))
        self.assert_result(receiver.apply_rune(self.home, token), "updated", "updated")
        self.assertEqual(len(service.credentials), 1)
        self.assertEqual(service.credentials[0]["id"], credential_id(token))

        actual_shape = {
            "_tag": "IntegrationNotFoundError",
            "integrationID": "opencode-go",
            "message": "Integration not found: opencode-go",
        }
        service = FakeService()
        service.integration_exists = False
        service.missing_override = actual_shape
        service, port = self.start_service(service)
        actual_home = self.base / "404-actual-shape"
        actual_home.mkdir()
        self.write_registration(
            self.registration(port, password=PASSWORD), home=actual_home
        )
        self.assert_result(
            receiver.apply_rune(actual_home, token), "updated", "updated", token
        )
        self.assertEqual(len(service.credentials), 1)
        self.assertEqual(service.credentials[0]["id"], credential_id(token))

        bad_bodies = [
            ("wrong-name", {"name": "OtherNotFound", "data": {"integrationID": "opencode-go"}}),
            ("wrong-integration", {"name": "IntegrationNotFoundError", "data": {"integrationID": "other"}}),
            ("missing-data", {"name": "IntegrationNotFoundError"}),
            ("top-level-wrong-tag", {"_tag": "OtherNotFound", "integrationID": "opencode-go", "message": "x"}),
            ("top-level-wrong-integration", {"_tag": "IntegrationNotFoundError", "integrationID": "other", "message": "x"}),
            ("top-level-missing-message", {"_tag": "IntegrationNotFoundError", "integrationID": "opencode-go"}),
            ("top-level-missing-tag", {"integrationID": "opencode-go", "message": "x"}),
            ("mixed-same", {"_tag": "IntegrationNotFoundError", "integrationID": "opencode-go", "message": "x", "name": "IntegrationNotFoundError", "data": {"integrationID": "opencode-go"}}),
            ("mixed-conflict", {"_tag": "IntegrationNotFoundError", "integrationID": "other", "message": "x", "name": "IntegrationNotFoundError", "data": {"integrationID": "opencode-go"}}),
            ("legacy-with-top-level-id", {"name": "IntegrationNotFoundError", "data": {"integrationID": "opencode-go"}, "integrationID": "opencode-go"}),
            ("top-level-with-data", {"_tag": "IntegrationNotFoundError", "integrationID": "opencode-go", "message": "x", "data": {"integrationID": "opencode-go"}}),
        ]
        for name, body in bad_bodies:
            with self.subTest(name=name):
                service = FakeService()
                service.integration_exists = False
                service.integration_override = (404, body)
                service, port = self.start_service(service)
                home = self.base / f"404-{name}"
                home.mkdir()
                self.write_registration(self.registration(port, password=PASSWORD), home=home)
                self.assert_result(receiver.apply_rune(home, token), "failed",
                                   "service_protocol_error")
                self.assertEqual([r[1] for r in service.requests if r[0] == "POST"], [])

    # -- failed writes, conflict, activation, and post-checks ----------

    def test_create_conflict_and_rejected_writes_do_not_fallback_or_leak(self):
        receiver = self.load_receiver()
        token = "sk-synthetic-rejected-token"
        cred_id = credential_id(token)
        def response(**changes):
            data = {"id": cred_id, "integrationID": "opencode-go", "active": True,
                    "value": {"type": "key", "key": token}}
            data.update(changes)
            return (200, {"data": data})
        cases = [
            ("conflict", (409, {"name": "ConflictError", "data": {}}), "credential_conflict"),
            ("server-error", (500, {"name": "Internal", "data": {}}), "credential_rejected"),
            ("bad-json", (200, b"{raw-bad"), "credential_rejected"),
            ("wrong-id", response(id="wrong"), "credential_rejected"),
            ("wrong-integration", response(integrationID="other"), "credential_rejected"),
            ("inactive", response(active=False), "credential_rejected"),
            ("wrong-method", response(value={"type": "oauth", "key": token}), "credential_rejected"),
            ("wrong-key", response(value={"type": "key", "key": "wrong-secret"}), "credential_rejected"),
        ]
        for name, override, reason in cases:
            with self.subTest(name=name):
                service = FakeService()
                other = credential("cred_other", "Other", "other-secret", True)
                service.credentials = [other]
                service.create_override = override
                service, port = self.start_service(service)
                home = self.base / f"write-{name}"
                home.mkdir()
                self.write_registration(self.registration(port, password=PASSWORD), home=home)
                result = receiver.apply_rune(home, token)
                self.assert_result(result, "failed", reason, token, cred_id,
                                   PASSWORD, "raw-bad", "wrong-secret")
                self.assertEqual([(r[0], r[1]) for r in service.requests], [
                    ("GET", "/api/info"),
                    ("GET", "/api/integration/opencode-go"),
                    ("POST", "/api/credential"),
                ])
                self.assertEqual(service.credentials, [other])

    def test_activation_failure_and_postcheck_failure_are_reported(self):
        receiver = self.load_receiver()
        token = "sk-synthetic-activate"
        cred_id = credential_id(token)
        cases = [
            ("activate-rejected", {"activate_override": (500, {"name": "Error", "data": {}})}, "activation_failed"),
            ("postcheck-inactive", {"after_activate": lambda svc: svc.credentials.reverse()}, "credential_unverified"),
            ("postcheck-removed", {"after_activate": lambda svc: svc.credentials.pop(0)}, "credential_unverified"),
        ]
        for name, attrs, reason in cases:
            with self.subTest(name=name):
                service = FakeService()
                service.credentials = [
                    credential("cred_other", "Other", "other-secret", False),
                    credential(cred_id, LABEL, token, False),
                ]
                for key, value in attrs.items():
                    setattr(service, key, value)
                service, port = self.start_service(service)
                home = self.base / f"act-{name}"
                home.mkdir()
                self.write_registration(self.registration(port, password=PASSWORD), home=home)
                self.assert_result(receiver.apply_rune(home, token), "failed", reason,
                                   token, cred_id, PASSWORD)
                expected = [
                    ("GET", "/api/info"),
                    ("GET", "/api/integration/opencode-go"),
                    ("POST", f"/api/credential/{cred_id}/activate"),
                ]
                if name != "activate-rejected":
                    expected.append(("GET", "/api/integration/opencode-go"))
                self.assertEqual([(r[0], r[1]) for r in service.requests], expected)
                self.assertEqual(service.requests[2][2], b"")

    # -- protocol safety, pinned socket, XDG, and overrides -------------

    def test_stale_reassigned_port_receives_no_bytes_before_peer_check(self):
        receiver = self.load_receiver()
        token = "sk-synthetic-stale-port"
        proc = subprocess.Popen(
            [sys.executable, "-B", "-c", _CHILD_LISTENER, str(PID), VERSION],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        self.addCleanup(proc.stderr.close)
        self.addCleanup(proc.stdout.close)
        self.addCleanup(lambda: (proc.poll() is None and proc.kill(), proc.wait(timeout=5)))
        port = int(proc.stdout.readline())
        home = self.base / "stale-port"
        home.mkdir()
        self.write_registration(self.registration(port, password=PASSWORD), home=home)
        self.assert_result(
            receiver.apply_rune(home, token), "failed", "service_unavailable",
            token, PASSWORD, str(port),
        )
        self.assertEqual(int(proc.stdout.readline()), 0)

    def test_protocol_errors_do_not_retry_or_open_a_second_socket(self):
        receiver = self.load_receiver()
        token = "sk-synthetic-protocol"
        for name, override in [
            ("wrong-id", (200, {"data": {"id": "other", "connections": []}})),
            ("bad-connections", (200, {"data": {"id": "opencode-go", "connections": "bad"}})),
            ("bad-row", (200, {"data": {"id": "opencode-go", "connections": [
                {"type": "credential", "id": 5}]}})),
        ]:
            with self.subTest(name=name):
                service = FakeService()
                service.integration_override = override
                service, port = self.start_service(service)
                home = self.base / f"proto-{name}"
                home.mkdir()
                self.write_registration(self.registration(port, password=PASSWORD), home=home)
                self.assert_result(receiver.apply_rune(home, token), "failed",
                                   "service_protocol_error", token)
                self.assertEqual([r[1] for r in service.requests if r[0] == "POST"], [])

        service, port = self.start_service()
        service.close_after_request = True
        home = self.base / "pinned-close"
        home.mkdir()
        self.write_registration(self.registration(port, password=PASSWORD), home=home)
        self.assert_result(receiver.apply_rune(home, token), "failed", "service_unavailable")
        self.assertEqual(service.tcp_connections, 1)
        self.assertEqual([(r[0], r[1]) for r in service.requests], [("GET", "/api/info")])

        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.bind(("127.0.0.1", 0))
        unused_port = listener.getsockname()[1]
        listener.close()
        home = self.base / "unavailable"
        home.mkdir()
        self.write_registration(self.registration(unused_port, password=PASSWORD), home=home)
        self.assert_result(receiver.apply_rune(home, token), "failed",
                           "service_unavailable", token, PASSWORD)

    def test_process_home_supports_absolute_xdg_but_synthetic_homes_ignore_it(self):
        receiver = self.load_receiver()
        token = "sk-synthetic-xdg"
        service, port = self.start_service()
        xdg_state = self.base / "xdg-state" / "custom-state"
        self.write_registration(self.registration(port, password=PASSWORD), state_root=xdg_state)
        actual_home = self.base / "actual-home"
        actual_home.mkdir()
        with mock.patch.dict(os.environ, {
            "HOME": str(actual_home), "USERPROFILE": str(actual_home),
            "XDG_STATE_HOME": str(xdg_state),
        }):
            self.assert_result(receiver.apply_rune(None, token), "updated", "updated", token)
        self.assertEqual(service.tcp_connections, 1)

        service.requests.clear()
        service.tcp_connections = 0
        self.assert_result(receiver.apply_rune(self.home, token), "skipped", "profile_missing")
        self.assertEqual(service.requests, [])
        self.assertEqual(service.tcp_connections, 0)

    def test_process_home_overrides_fail_closed_without_connecting(self):
        receiver = self.load_receiver()
        token = "sk-synthetic-override"
        service, port = self.start_service()
        state_root = self.base / "override-state"
        self.write_registration(self.registration(port, password=PASSWORD), state_root=state_root)
        actual_home = self.base / "override-home"
        actual_home.mkdir()
        for env in [
            {"OPENCODE_SERVER_URL": f"http://127.0.0.1:{port}"},
            {"OPENCODE_CHANNEL": "beta"},
            {"OPENCODE_CHANNEL": "dev"},
        ]:
            with self.subTest(env=env), mock.patch.dict(os.environ, {
                "HOME": str(actual_home), "USERPROFILE": str(actual_home),
                "XDG_STATE_HOME": str(state_root), **env,
            }):
                self.assert_result(receiver.apply_rune(None, token), "failed",
                                   "unsupported_override", token, PASSWORD)
                self.assertEqual(service.requests, [])
                self.assertEqual(service.tcp_connections, 0)

    def test_ipv6_loopback_registration_with_optional_slash(self):
        receiver = self.load_receiver()
        try:
            service, port = self.start_service(ipv6=True)
        except OSError:
            self.skipTest("IPv6 loopback unavailable")
        token = "sk-synthetic-ipv6"
        self.write_registration(self.registration(
            port, password=PASSWORD, url=f"http://[::1]:{port}/"))
        self.assert_result(receiver.apply_rune(self.home, token), "updated", "updated", token)

    def test_deferred_accept_is_verified_within_bounded_deadline(self):
        receiver = self.load_receiver()
        service, port = self.start_service(defer_accept=True)
        token = "sk-synthetic-deferred-accept"
        self.write_registration(self.registration(port, password=PASSWORD))
        self.assert_result(receiver.apply_rune(self.home, token), "updated", "updated", token)
        self.assertEqual(len(service.credentials), 1)
        self.assertEqual(service.credentials[0]["id"], credential_id(token))
    def write_five_profiles(self, home, old):
        home = Path(home)
        def write(relative, content):
            path = home / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")
        write(".pi/agent/auth.json", json.dumps({
            "anthropic": {"type": "api_key", "key": "keep-pi"},
            "opencode-go": {"type": "api_key", "key": old},
        }))
        write(".gentle-shell/agent/auth.json", json.dumps({
            "openai": {"type": "api_key", "key": "keep-gentle"},
            "opencode-go": {"type": "api_key", "key": old},
        }))
        write(".hermes/.env",
              f"OPENCODE_ZEN_API_KEY=keep-zen\nOPENCODE_GO_API_KEY={old}\n")
        write(".config/token-bar/credentials.json", json.dumps({
            "theme": "dark", "opencodeGoKey": old,
        }))
        write(".local/share/opencode/auth.json", json.dumps({
            "anthropic": {"type": "api", "key": "keep-opencode"},
            "opencode-go": {"type": "api", "key": old,
                            "metadata": {"account": "shared"}},
        }))

    def test_apply_key_integrates_rune_with_five_profiles_and_toggle(self):
        receiver = self.load_receiver()
        service, port = self.start_service()
        self.write_five_profiles(self.home, "sk-fabricated-old")
        self.write_registration(self.registration(port), home=self.home)
        token_a = "sk-fabricated-integrated-A"
        report = receiver.apply_key(token_a, home=self.home)
        self.assertEqual(report["schema"], "opencode-go-switcher.receiver.v3")
        self.assertEqual(report["result"], "updated")
        self.assertEqual(report["exit_code"], 0)
        self.assertTrue(report["ok"])
        self.assertEqual(
            list(report["clients"]),
            ["pi", "gentle_shell", "hermes", "token_bar", "opencode", "rune"],
        )
        for client in report["clients"].values():
            self.assertEqual(client, {"status": "updated", "reason": "updated"})
        self.assertEqual(len(service.credentials), 1)
        self.assertEqual(service.credentials[0]["id"], credential_id(token_a))
        self.assertTrue(service.credentials[0]["active"])
        self.assertNotIn(token_a, json.dumps(report))
        for relative in (
            ".pi/agent/auth.json",
            ".gentle-shell/agent/auth.json",
            ".config/token-bar/credentials.json",
            ".local/share/opencode/auth.json",
        ):
            self.assertIn(token_a, (self.home / relative).read_text(encoding="utf-8"))
        self.assertIn(
            f"OPENCODE_GO_API_KEY={token_a}\n",
            (self.home / ".hermes/.env").read_text(encoding="utf-8"),
        )

        token_b = "sk-fabricated-integrated-B"
        report_b = receiver.apply_key(token_b, home=self.home)
        self.assertEqual(report_b["result"], "updated")
        self.assertEqual(service.credentials[0]["id"], credential_id(token_b))
        self.assertEqual(len(service.credentials), 2)
        self.assertIn(token_b, (self.home / ".pi/agent/auth.json").read_text(encoding="utf-8"))

    def test_apply_key_default_home_honors_xdg_but_explicit_home_isolated(self):
        receiver = self.load_receiver()
        service, port = self.start_service()
        self.write_five_profiles(self.home, "sk-fabricated-old")
        state_root = self.base / "xdg-state"
        self.write_registration(
            self.registration(port), state_root=state_root, home=self.home
        )
        token_a = "sk-fabricated-default-A"
        default_report = receiver.apply_key(token_a)
        self.assertEqual(default_report["schema"], "opencode-go-switcher.receiver.v3")
        self.assertEqual(default_report["clients"]["rune"],
                         {"status": "updated", "reason": "updated"})
        self.assertEqual(len(service.credentials), 1)
        self.assertEqual(service.credentials[0]["id"], credential_id(token_a))

        requests_before = list(service.requests)
        service.credentials.clear()
        token_b = "sk-fabricated-explicit-B"
        explicit_report = receiver.apply_key(token_b, home=self.home)
        self.assertEqual(explicit_report["clients"]["rune"],
                         {"status": "skipped", "reason": "profile_missing"})
        self.assertEqual(service.requests, requests_before)
        self.assertEqual(service.credentials, [])
        self.assertIn(token_b, (self.home / ".pi/agent/auth.json").read_text(encoding="utf-8"))
        self.assertIn(
            f"OPENCODE_GO_API_KEY={token_b}\n",
            (self.home / ".hermes/.env").read_text(encoding="utf-8"),
        )


if __name__ == "__main__":
    unittest.main()
