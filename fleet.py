"""Fixed device inventory and safe SSH dispatch for OpenCode Go Switcher.

The fleet is a closed set of six logical devices. Callers select a subset (or
all) by logical id or fixed address; arbitrary hosts are refused before any
side effect. Remote updates reuse the trusted, self-contained ``receiver.py``
over SSH stdin with strict host verification and fixed Python launchers. The
selected token never appears in argv, environment variables, files, or logs.
"""

import importlib.util
import json
from pathlib import Path
import re
import socket
import subprocess


SCHEMA = "opencode-go-switcher.fleet.v3"
RECEIVER_SCHEMA = "opencode-go-switcher.receiver.v3"
RECEIVER_PATH = Path(__file__).resolve().with_name("receiver.py")
CLIENT_NAMES = ("pi", "gentle_shell", "hermes", "token_bar", "opencode", "rune")
EXIT_CODES = {
    "updated": 0,
    "failed": 1,
    "invalid_input": 2,
    "no_profiles": 3,
    "partial": 4,
}
CLIENT_REASONS = frozenset(
    {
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
)
RUNE_REASONS = frozenset(
    {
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
)
_SKIPPED_REASONS = frozenset(
    {"profile_missing", "linked_to_missing_pi", "not_attempted"}
)
_DEVICES = (
    {
        "id": "hexatron",
        "label": "Hexatron",
        "addresses": ("192.168.1.31",),
        "platform": "posix",
        "local_controller": False,
        "identity_source": "assumption",
    },
    {
        "id": "windows",
        "label": "Windows",
        "addresses": ("192.168.1.42",),
        "platform": "windows",
        "local_controller": False,
        "identity_source": "assumption",
    },
    {
        "id": "mac-mini",
        "label": "Mac mini",
        "addresses": ("192.168.1.17",),
        "platform": "posix",
        "local_controller": False,
        "identity_source": "assumption",
    },
    {
        "id": "legion",
        "label": "Legion",
        "addresses": ("192.168.1.149",),
        "platform": "posix",
        "local_controller": True,
        "identity_source": "assumption",
    },
    {
        "id": "unnamed",
        "label": "Windows (.77)",
        "addresses": ("192.168.1.77",),
        "platform": "windows",
        "local_controller": False,
        "identity_source": "assumption",
    },
    {
        "id": "macbook-neo",
        "label": "MacBook Neo",
        "addresses": ("192.168.1.97",),
        "platform": "posix",
        "local_controller": False,
        "identity_source": "assumption",
    },
)
_DEVICE_BY_ID = {device["id"]: device for device in _DEVICES}
_ADDRESS_TO_ID = {
    address: device["id"]
    for device in _DEVICES
    for address in device["addresses"]
}
_USERNAME_RE = re.compile(r"\A[A-Za-z_][A-Za-z0-9._-]{0,63}\Z")
SSH_BINARY = "ssh"
SSH_TIMEOUT_SECONDS = 45
SSH_OPTIONS = (
    "-T",
    "-o",
    "BatchMode=yes",
    "-o",
    "StrictHostKeyChecking=yes",
    "-o",
    "ForwardAgent=no",
    "-o",
    "ForwardX11=no",
    "-o",
    "ClearAllForwardings=yes",
    "-o",
    "ConnectTimeout=10",
    "-o",
    "ServerAliveInterval=10",
    "-o",
    "ServerAliveCountMax=2",
    "-o",
    "NumberOfPasswordPrompts=0",
)
_BOOTSTRAP_POSIX = (
    'import sys,io;d=sys.stdin.buffer.read();t,_,s=d.partition(b"\\n");'
    'sys.stdin=type("_S",(),{"buffer":io.BytesIO(t+b"\\n")});'
    'exec(compile(s,"receiver.py","exec"),'
    '{"__name__":"__main__","__file__":"receiver.py"})'
)
_BOOTSTRAP_WINDOWS = (
    "import sys,io;d=sys.stdin.buffer.read();t,_,s=d.partition(b'\\n');"
    "sys.stdin=type('_S',(),{'buffer':io.BytesIO(t+b'\\n')});"
    "exec(compile(s,'receiver.py','exec'),"
    "{'__name__':'__main__','__file__':'receiver.py'})"
)
_DISPATCH_COMMANDS = {
    "posix": "python3 -B -I -c '" + _BOOTSTRAP_POSIX + "'",
    "windows": 'py -3 -B -I -c "' + _BOOTSTRAP_WINDOWS + '"',
}


class InvalidInput(ValueError):
    """Input rejection carrying only a fixed, sanitized reason code."""

    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


def list_devices():
    """Return a fresh JSON-compatible list of the six fixed logical devices."""
    return [
        {
            "id": device["id"],
            "label": device["label"],
            "addresses": list(device["addresses"]),
            "platform": device["platform"],
            "local_controller": device["local_controller"],
            "identity_source": device["identity_source"],
        }
        for device in _DEVICES
    ]


def normalize_selection(selection=None):
    """Return selected logical device ids in fixed fleet order, deduplicated.

    ``None`` or ``"all"`` selects all six devices. A single logical id/address
    or an iterable of ids/addresses is accepted; unknown hosts, empty
    selections, and non-string entries raise ``InvalidInput``.
    """
    if selection is None or selection == "all":
        return tuple(device["id"] for device in _DEVICES)
    if isinstance(selection, str):
        items = [selection]
    elif isinstance(selection, (bytes, bytearray, dict)):
        raise InvalidInput("invalid_selection")
    else:
        try:
            items = list(selection)
        except TypeError:
            raise InvalidInput("invalid_selection")
    if not items:
        raise InvalidInput("invalid_selection")
    chosen = set()
    for item in items:
        if not isinstance(item, str):
            raise InvalidInput("invalid_selection")
        device_id = item if item in _DEVICE_BY_ID else _ADDRESS_TO_ID.get(item)
        if device_id is None:
            raise InvalidInput("invalid_selection")
        chosen.add(device_id)
    return tuple(device["id"] for device in _DEVICES if device["id"] in chosen)


def _normalize_usernames(usernames):
    if usernames is None:
        return {}
    if not isinstance(usernames, dict):
        raise InvalidInput("invalid_username")
    result = {}
    for key, username in usernames.items():
        if not isinstance(key, str):
            raise InvalidInput("invalid_username")
        device_id = key if key in _DEVICE_BY_ID else _ADDRESS_TO_ID.get(key)
        if device_id is None:
            raise InvalidInput("invalid_username")
        if not isinstance(username, str) or _USERNAME_RE.fullmatch(username) is None:
            raise InvalidInput("invalid_username")
        if device_id in result and result[device_id] != username:
            raise InvalidInput("invalid_username")
        result[device_id] = username
    return result


def _load_receiver():
    spec = importlib.util.spec_from_file_location(
        "opencode_go_switcher_receiver", RECEIVER_PATH
    )
    if spec is None or spec.loader is None:
        raise RuntimeError("receiver unavailable")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _invalid_report():
    return {
        "schema": SCHEMA,
        "ok": False,
        "result": "invalid_input",
        "exit_code": EXIT_CODES["invalid_input"],
        "devices": [],
    }


def _default_local_addresses():
    found = set()
    try:
        infos = socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET)
        found.update(info[4][0] for info in infos if info[4])
    except OSError:
        pass
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.connect(("192.168.1.1", 9))
            found.add(sock.getsockname()[0])
        finally:
            sock.close()
    except OSError:
        pass
    return frozenset(found)


def _resolve_local_addresses(local_addresses):
    if local_addresses is None:
        return _default_local_addresses()
    if isinstance(local_addresses, str):
        return frozenset({local_addresses})
    try:
        return frozenset(str(item) for item in local_addresses)
    except TypeError:
        raise InvalidInput("invalid_selection")


def _not_attempted_clients():
    return {
        name: {"status": "skipped", "reason": "not_attempted"}
        for name in CLIENT_NAMES
    }


def _device_failure(device, address, transport, reason):
    return {
        "id": device["id"],
        "label": device["label"],
        "address": address,
        "transport": transport,
        "ok": False,
        "result": "failed",
        "reason": reason,
        "clients": _not_attempted_clients(),
    }


MAX_REMOTE_REPORT_BYTES = 65536
_REPORT_KEYS = {"schema", "ok", "result", "exit_code", "clients"}
_CLIENT_KEYS = {"status", "reason"}
_STATUSES = {"updated", "skipped", "failed"}
_REPORT_RESULTS = {"updated", "partial", "failed", "no_profiles"}


def _ssh_argv(address, username, extra_options, remote_command):
    argv = [SSH_BINARY, *SSH_OPTIONS]
    if username is not None:
        argv.extend(["-l", username])
    argv.extend(extra_options)
    argv.extend([address, remote_command])
    return argv


def _run_ssh(argv, input_bytes):
    try:
        proc = subprocess.run(
            argv,
            input=input_bytes,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=SSH_TIMEOUT_SECONDS,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return None, "timeout"
    except OSError:
        return None, "ssh_failed"
    return proc, None


def _sanitize_report(data, returncode=None):
    if not isinstance(data, dict) or set(data) != _REPORT_KEYS:
        return None, "invalid_response"
    if data["schema"] != RECEIVER_SCHEMA:
        return None, "invalid_response"
    result = data["result"]
    if not isinstance(result, str) or result not in _REPORT_RESULTS:
        return None, "invalid_response"
    if not isinstance(data["ok"], bool) or data["ok"] != (result == "updated"):
        return None, "invalid_response"
    exit_code = data["exit_code"]
    if (
        isinstance(exit_code, bool)
        or not isinstance(exit_code, int)
        or exit_code != EXIT_CODES[result]
    ):
        return None, "invalid_response"
    if returncode is not None and returncode != exit_code:
        return None, "invalid_response"
    raw_clients = data["clients"]
    if not isinstance(raw_clients, dict) or set(raw_clients) != set(CLIENT_NAMES):
        return None, "invalid_response"
    clients = {}
    statuses = []
    for name in CLIENT_NAMES:
        client = raw_clients[name]
        if not isinstance(client, dict) or set(client) != _CLIENT_KEYS:
            return None, "invalid_response"
        status = client["status"]
        reason = client["reason"]
        allowed = RUNE_REASONS if name == "rune" else CLIENT_REASONS
        if (
            not isinstance(status, str)
            or status not in _STATUSES
            or not isinstance(reason, str)
            or reason not in allowed
        ):
            return None, "invalid_response"
        if status == "updated":
            if reason != "updated" and not (
                name == "gentle_shell" and reason == "shared_with_pi"
            ):
                return None, "invalid_response"
        elif status == "skipped":
            if reason not in _SKIPPED_REASONS:
                return None, "invalid_response"
            if reason == "linked_to_missing_pi" and name != "gentle_shell":
                return None, "invalid_response"
        elif reason == "updated" or reason == "shared_with_pi" or reason in _SKIPPED_REASONS:
            return None, "invalid_response"
        clients[name] = {"status": status, "reason": reason}
        statuses.append(status)
    has_updated = "updated" in statuses
    has_failed = "failed" in statuses
    expected = (
        "partial"
        if has_updated and has_failed
        else "failed"
        if has_failed
        else "updated"
        if has_updated
        else "no_profiles"
    )
    if result != expected:
        return None, "invalid_response"
    return {"result": result, "clients": clients}, None


def _parse_remote_report(stdout, returncode):
    if returncode == 255:
        return None, "ssh_failed"
    if len(stdout) > MAX_REMOTE_REPORT_BYTES:
        return None, "invalid_response"
    try:
        text = stdout.decode("utf-8")
        if text.endswith("\r\n"):
            text = text[:-2]
        elif text.endswith("\n"):
            text = text[:-1]
        if not text or "\n" in text or "\r" in text:
            return None, "invalid_response"
        data = json.loads(
            text,
            parse_constant=lambda _value: (_ for _ in ()).throw(ValueError()),
        )
    except (UnicodeDecodeError, ValueError, RecursionError):
        return None, "invalid_response"
    return _sanitize_report(data, returncode)


def _device_from_report(device, address, transport, report):
    clients = {
        name: {
            "status": report["clients"][name]["status"],
            "reason": report["clients"][name]["reason"],
        }
        for name in CLIENT_NAMES
    }
    statuses = [clients[name]["status"] for name in CLIENT_NAMES]
    has_updated = "updated" in statuses
    has_failed = "failed" in statuses
    if all(status == "updated" for status in statuses):
        result, reason = "updated", "updated"
    elif has_updated:
        result = "partial"
        reason = "client_failed" if has_failed else "client_skipped"
    elif has_failed:
        result, reason = "failed", "client_failed"
    else:
        result, reason = "no_profiles", "no_profiles"
    return {
        "id": device["id"],
        "label": device["label"],
        "address": address,
        "transport": transport,
        "ok": result == "updated",
        "result": result,
        "reason": reason,
        "clients": clients,
    }


def _dispatch_remote(device, address, username, extra_options, token, source):
    argv = _ssh_argv(
        address,
        username,
        extra_options,
        _DISPATCH_COMMANDS[device["platform"]],
    )
    payload = token.encode("ascii") + b"\n" + source
    proc, transport_failure = _run_ssh(argv, payload)
    if transport_failure is not None:
        return _device_failure(device, address, "ssh", transport_failure)
    parsed, failure = _parse_remote_report(proc.stdout, proc.returncode)
    if failure is not None:
        return _device_failure(device, address, "ssh", failure)
    return _device_from_report(device, address, "ssh", parsed)


def _dispatch_local(device, token, local_home):
    address = device["addresses"][0]
    try:
        raw_report = _load_receiver().apply_key(token, home=local_home)
        report, failure = _sanitize_report(raw_report)
    except Exception:
        report, failure = None, "local_failed"
    if failure is not None:
        return _device_failure(device, address, "local", "local_failed")
    return _device_from_report(device, address, "local", report)


def _build_report(device_results):
    statuses = [item["result"] for item in device_results]
    if statuses and all(status == "updated" for status in statuses):
        result = "updated"
    elif any(status in ("updated", "partial") for status in statuses):
        result = "partial"
    elif statuses and all(status == "no_profiles" for status in statuses):
        result = "no_profiles"
    else:
        result = "failed"
    return {
        "schema": SCHEMA,
        "ok": result == "updated",
        "result": result,
        "exit_code": EXIT_CODES[result],
        "devices": device_results,
    }


def dispatch(
    token,
    selection=None,
    usernames=None,
    *,
    local_home=None,
    local_addresses=None,
):
    """Validate inputs and dispatch one selected token to selected devices."""
    try:
        receiver = _load_receiver()
        if not isinstance(token, str) or not receiver._valid_token(token):
            raise InvalidInput("invalid_token")
        selected = normalize_selection(selection)
        overrides = _normalize_usernames(usernames)
        source = RECEIVER_PATH.read_bytes()
        local_set = _resolve_local_addresses(local_addresses)
    except InvalidInput:
        return _invalid_report()
    results = []
    for device_id in selected:
        device = _DEVICE_BY_ID[device_id]
        username = overrides.get(device_id)
        if device["local_controller"] and "192.168.1.149" in local_set:
            result = _dispatch_local(device, token, local_home)
        else:
            result = _dispatch_remote(
                device,
                device["addresses"][0],
                username,
                (),
                token,
                source,
            )
        results.append(result)
    return _build_report(results)
