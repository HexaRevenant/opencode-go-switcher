"""Per-device OpenCode Go credential receiver.

Self-contained Python 3 standard-library module. It reads one selected token
from stdin, updates the existing credential stores of:
  - Pi agent profile          (~/.pi/agent/auth.json)
  - Gentle Shell agent home   (~/.gentle-shell/agent/auth.json), including
                              shared/linked Pi homes
  - Hermes profile            (POSIX: ~/.hermes/.env; Windows: non-empty
                              HERMES_HOME, else %LOCALAPPDATA%\\hermes, else
                              .hermes fallback; OPENCODE_GO_API_KEY)
  - Token Bar preferences     (~/.config/token-bar/credentials.json,
                              opencodeGoKey)
  - OpenCode auth profile     (~/.local/share/opencode/auth.json,
                              opencode-go)

It never changes model/provider selection or OpenCode Zen credentials, never
follows symlinks for writes, and never prints the token. The documented
callable for dispatch code is ``apply_key``; the CLI is ``main`` /
``python3 receiver.py < token``.

The Rune adapter (``apply_rune``) updates the selected OpenCode Go credential
through the authenticated local OpenCode v2 service registration under the
supplied home. It uses no subprocesses, environment secrets, or other files.
"""

import base64
import errno
import hashlib
import http.client
import json
import math
import os
from pathlib import Path
import re
import socket
import stat
import sys
import tempfile
import time


SCHEMA = "opencode-go-switcher.receiver.v3"
PROVIDER_ID = "opencode-go"
HERMES_ENV_KEY = "OPENCODE_GO_API_KEY"
TOKEN_BAR_KEY = "opencodeGoKey"
MAX_TOKEN_BYTES = 512
MAX_FILE_BYTES = 2 * 1024 * 1024
_EXIT_CODES = {
    "updated": 0,
    "failed": 1,
    "invalid_input": 2,
    "no_profiles": 3,
    "partial": 4,
}
_TOKEN_RE = re.compile(r"\A[-A-Za-z0-9._~+/:@=]{1,512}\Z")
_TARGET_KEY_CF = HERMES_ENV_KEY.casefold()
RUNE_CREDENTIAL_PREFIX = "cred_ogs_"
RUNE_CREDENTIAL_DOMAIN = b"opencode-go-switcher:rune:v1\0"
RUNE_LABEL = "OpenCode Go Switcher"
RUNE_MAX_RESPONSE_BYTES = 64 * 1024
RUNE_IO_TIMEOUT = 3.0
RUNE_TOTAL_TIMEOUT = 8.0
_RUNE_URL_RE = re.compile(r"\Ahttp://(127\.0\.0\.1|\[::1\]):([1-9][0-9]{0,4})/?\Z")
_RUNE_DEFAULT_CHANNELS = {
    "default", "stable", "latest", "local", "release", "prod", "production",
}


class ClientFailure(Exception):
    """Internal failure with a fixed, sanitized reason code."""

    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


class _DuplicateKey(ValueError):
    pass


def _client(status, reason):
    return {"status": status, "reason": reason}


def _build_report(clients):
    statuses = [item["status"] for item in clients.values()]
    updated = statuses.count("updated")
    failed = statuses.count("failed")
    if failed and updated:
        result = "partial"
    elif failed:
        result = "failed"
    elif updated:
        result = "updated"
    else:
        result = "no_profiles"
    return {
        "schema": SCHEMA,
        "ok": result == "updated",
        "result": result,
        "exit_code": _EXIT_CODES[result],
        "clients": clients,
    }


def _invalid_report():
    return {
        "schema": SCHEMA,
        "ok": False,
        "result": "invalid_input",
        "exit_code": _EXIT_CODES["invalid_input"],
        "clients": {
            "pi": _client("skipped", "not_attempted"),
            "gentle_shell": _client("skipped", "not_attempted"),
            "hermes": _client("skipped", "not_attempted"),
            "token_bar": _client("skipped", "not_attempted"),
            "opencode": _client("skipped", "not_attempted"),
            "rune": _client("skipped", "not_attempted"),
        },
    }


def _default_home():
    keys = ("USERPROFILE", "HOME") if os.name == "nt" else ("HOME", "USERPROFILE")
    for key in keys:
        value = os.environ.get(key)
        if value:
            return value
    return str(Path.home())


def _resolve_home(home):
    raw = _default_home() if home is None else os.fspath(home)
    if isinstance(raw, bytes):
        raw = os.fsdecode(raw)
    return Path(os.path.abspath(os.path.expanduser(str(raw))))


def _is_windows():
    return os.name == "nt"


def _valid_token(token):
    return isinstance(token, str) and _TOKEN_RE.fullmatch(token) is not None


def _read_token(stream):
    try:
        raw = stream.read(MAX_TOKEN_BYTES + 3)
    except (OSError, ValueError):
        return None
    if len(raw) > MAX_TOKEN_BYTES + 2:
        return None
    if raw.endswith(b"\n"):
        raw = raw[:-1]
        if raw.endswith(b"\r"):
            raw = raw[:-1]
    elif raw.endswith(b"\r"):
        return None
    if not raw or b"\r" in raw or b"\n" in raw:
        return None
    try:
        token = raw.decode("ascii")
    except UnicodeDecodeError:
        return None
    return token if _valid_token(token) else None


def _lstat_or_none(path):
    try:
        return os.lstat(str(path))
    except OSError as exc:
        if exc.errno in (errno.ENOENT, errno.ENOTDIR):
            return None
        raise ClientFailure("read_failed")


def _ensure_safe_profile_dir(path, home):
    try:
        relative = path.relative_to(home)
    except ValueError:
        raise ClientFailure("symlink_refused")
    current = home
    for part in relative.parts:
        current = current / part
        info = _lstat_or_none(current)
        if info is None:
            return False
        if stat.S_ISLNK(info.st_mode):
            raise ClientFailure("symlink_refused")
        if not stat.S_ISDIR(info.st_mode):
            raise ClientFailure("not_a_directory")
    return True


def _ensure_safe_absolute_profile_dir(path):
    text = os.fspath(path)
    parts = path.parts[1:]
    if (
        not path.is_absolute()
        or not parts
        or "\x00" in text
        or text.startswith(("\\\\", "//"))
        or any(part in (".", "..") for part in parts)
    ):
        raise ClientFailure("symlink_refused")
    if os.name == "nt" and (
        len(text) < 3
        or not text[0].isalpha()
        or text[1] != ":"
        or text[2] not in "\\/"
    ):
        raise ClientFailure("symlink_refused")
    current = Path(path.anchor)
    for part in parts:
        current = current / part
        info = _lstat_or_none(current)
        if info is None:
            return False
        if stat.S_ISLNK(info.st_mode):
            raise ClientFailure("symlink_refused")
        if not stat.S_ISDIR(info.st_mode):
            raise ClientFailure("not_a_directory")
    return True


def _is_alias_path(path, target):
    if not os.path.lexists(str(path)):
        return False
    try:
        if not os.path.exists(str(path)):
            return False
        return os.path.normcase(os.path.realpath(str(path))) == os.path.normcase(
            os.path.realpath(str(target))
        )
    except OSError:
        return False


def _read_optional_regular(path):
    info = _lstat_or_none(path)
    if info is None:
        return None
    if stat.S_ISLNK(info.st_mode):
        raise ClientFailure("symlink_refused")
    if not stat.S_ISREG(info.st_mode):
        raise ClientFailure("not_regular_file")
    if info.st_size > MAX_FILE_BYTES:
        raise ClientFailure("file_too_large")
    try:
        with open(str(path), "rb") as handle:
            data = handle.read(MAX_FILE_BYTES + 1)
    except FileNotFoundError:
        return None
    except OSError:
        raise ClientFailure("read_failed")
    if len(data) > MAX_FILE_BYTES:
        raise ClientFailure("file_too_large")
    return data


def _atomic_write(path, content):
    tmp_path = None
    fd = -1
    try:
        fd, tmp_name = tempfile.mkstemp(prefix=".tmp-", dir=str(path.parent))
        tmp_path = Path(tmp_name)
        try:
            os.chmod(tmp_name, 0o600)
        except OSError:
            if os.name == "posix":
                raise
        handle = os.fdopen(fd, "wb")
        fd = -1
        with handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(str(tmp_path), str(path))
        tmp_path = None
        if os.name == "posix":
            try:
                dir_fd = os.open(str(path.parent), os.O_RDONLY)
                try:
                    os.fsync(dir_fd)
                finally:
                    os.close(dir_fd)
            except OSError:
                pass
    except ClientFailure:
        raise
    except OSError:
        raise ClientFailure("write_failed")
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        if tmp_path is not None:
            try:
                os.unlink(str(tmp_path))
            except OSError:
                pass


def _unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise _DuplicateKey(key)
        result[key] = value
    return result


def _reject_constant(_value):
    raise ValueError("non-finite JSON constant")


def _parse_json_object(raw, reason):
    if raw.startswith(b"\xef\xbb\xbf"):
        raw = raw[3:]
    if b"\x00" in raw:
        raise ClientFailure(reason)
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise ClientFailure(reason)
    if not text.strip():
        raise ClientFailure(reason)
    try:
        value = json.loads(
            text,
            object_pairs_hook=_unique_pairs,
            parse_constant=_reject_constant,
        )
    except (ValueError, RecursionError):
        raise ClientFailure(reason)
    if not isinstance(value, dict):
        raise ClientFailure(reason)
    return value


def _validate_credentials(data):
    for credential in data.values():
        if not isinstance(credential, dict):
            raise ClientFailure("corrupt_json")
        kind = credential.get("type")
        if kind == "api_key":
            if "key" in credential and not isinstance(credential["key"], str):
                raise ClientFailure("corrupt_json")
            if "env" in credential:
                env = credential["env"]
                if not isinstance(env, dict) or any(
                    not isinstance(value, str) for value in env.values()
                ):
                    raise ClientFailure("corrupt_json")
        elif kind == "oauth":
            if not isinstance(credential.get("access"), str) or not isinstance(
                credential.get("refresh"), str
            ):
                raise ClientFailure("corrupt_json")
            expires = credential.get("expires")
            if (
                isinstance(expires, bool)
                or not isinstance(expires, (int, float))
                or not math.isfinite(expires)
            ):
                raise ClientFailure("corrupt_json")
        else:
            raise ClientFailure("corrupt_json")


def _update_auth_json(auth_path, token):
    raw = _read_optional_regular(auth_path)
    data = {} if raw is None else _parse_json_object(raw, "corrupt_json")
    _validate_credentials(data)
    updated = dict(data)
    updated[PROVIDER_ID] = {"type": "api_key", "key": token}
    content = json.dumps(updated, indent=2, ensure_ascii=False).encode("utf-8")
    _atomic_write(auth_path, content)


def _update_token_bar_credentials(credentials_path, token):
    raw = _read_optional_regular(credentials_path)
    data = {} if raw is None else _parse_json_object(raw, "corrupt_json")
    if TOKEN_BAR_KEY in data and not isinstance(data[TOKEN_BAR_KEY], str):
        raise ClientFailure("corrupt_json")
    updated = dict(data)
    updated[TOKEN_BAR_KEY] = token
    content = json.dumps(updated, indent=2, ensure_ascii=False).encode("utf-8")
    _atomic_write(credentials_path, content)


def _update_opencode_auth_json(auth_path, token):
    raw = _read_optional_regular(auth_path)
    data = {} if raw is None else _parse_json_object(raw, "corrupt_json")
    if PROVIDER_ID in data:
        existing = data[PROVIDER_ID]
        if not isinstance(existing, dict):
            raise ClientFailure("corrupt_json")
        if existing.get("type") != "api":
            raise ClientFailure("corrupt_json")
        if not isinstance(existing.get("key"), str):
            raise ClientFailure("corrupt_json")
        if "metadata" in existing:
            metadata = existing["metadata"]
            if not isinstance(metadata, dict) or any(
                not isinstance(value, str) for value in metadata.values()
            ):
                raise ClientFailure("corrupt_json")
        credential = dict(existing)
        credential["key"] = token
    else:
        credential = {"type": "api", "key": token}
    updated = dict(data)
    updated[PROVIDER_ID] = credential
    content = json.dumps(updated, indent=2, ensure_ascii=False).encode("utf-8")
    _atomic_write(auth_path, content)


def _process_pi(home, token):
    pi_dir = home / ".pi" / "agent"
    try:
        exists = _ensure_safe_profile_dir(pi_dir, home)
    except ClientFailure as exc:
        return _client("failed", exc.reason), False
    if not exists:
        return _client("skipped", "profile_missing"), False
    try:
        _update_auth_json(pi_dir / "auth.json", token)
        return _client("updated", "updated"), True
    except ClientFailure as exc:
        return _client("failed", exc.reason), True
    except Exception:
        return _client("failed", "internal_error"), True


def _shared_with_pi(pi_result):
    if pi_result["status"] == "updated":
        return _client("updated", "shared_with_pi")
    if pi_result["status"] == "failed":
        return _client("failed", "shared_profile_failed")
    return _client("skipped", "linked_to_missing_pi")


def _gentle_config_mode(gentle_root):
    root_info = _lstat_or_none(gentle_root)
    if root_info is None:
        return "default"
    if stat.S_ISLNK(root_info.st_mode):
        return "default"
    if not stat.S_ISDIR(root_info.st_mode):
        raise ClientFailure("not_a_directory")
    config_path = gentle_root / "config.json"
    config_info = _lstat_or_none(config_path)
    if config_info is None:
        return "default"
    if stat.S_ISLNK(config_info.st_mode):
        raise ClientFailure("symlink_refused")
    if not stat.S_ISREG(config_info.st_mode):
        raise ClientFailure("not_regular_file")
    raw = _read_optional_regular(config_path)
    if raw is None:
        return "default"
    data = _parse_json_object(raw, "config_invalid")
    if "home" not in data:
        return "default"
    value = data["home"]
    if not isinstance(value, str):
        raise ClientFailure("config_invalid")
    if value in ("isolated", "default"):
        return "default"
    if value == "link":
        return "link"
    if value:
        return "custom"
    raise ClientFailure("config_invalid")


def _process_gentle(home, token, pi_result, pi_dir_exists):
    gentle_root = home / ".gentle-shell"
    gentle_dir = gentle_root / "agent"
    pi_dir = home / ".pi" / "agent"
    try:
        mode = _gentle_config_mode(gentle_root)
    except ClientFailure as exc:
        return _client("failed", exc.reason)
    if mode == "link":
        return _shared_with_pi(pi_result)
    if mode == "custom":
        return _client("failed", "unsupported_custom_home")
    if pi_dir_exists and _is_alias_path(gentle_dir, pi_dir):
        return _shared_with_pi(pi_result)
    try:
        exists = _ensure_safe_profile_dir(gentle_dir, home)
    except ClientFailure as exc:
        return _client("failed", exc.reason)
    if not exists:
        return _client("skipped", "profile_missing")
    auth_path = gentle_dir / "auth.json"
    try:
        info = _lstat_or_none(auth_path)
        if info is not None and stat.S_ISLNK(info.st_mode):
            pi_auth = pi_dir / "auth.json"
            if pi_dir_exists and _is_alias_path(auth_path, pi_auth):
                return _shared_with_pi(pi_result)
            raise ClientFailure("symlink_refused")
        _update_auth_json(auth_path, token)
        return _client("updated", "updated")
    except ClientFailure as exc:
        return _client("failed", exc.reason)
    except Exception:
        return _client("failed", "internal_error")


def _split_env_lines(text):
    lines = []
    start = 0
    for index, char in enumerate(text):
        if char == "\n":
            line = text[start : index + 1]
            if line.endswith("\r\n"):
                lines.append((line[:-2], "\r\n"))
            else:
                lines.append((line[:-1], "\n"))
            start = index + 1
    if start < len(text):
        lines.append((text[start:], ""))
    return lines


def _check_quoted_value(value):
    stripped = value.lstrip(" \t")
    if not stripped or stripped[0] not in ("'", '"'):
        return
    quote = stripped[0]
    escaped = False
    close_index = None
    for index in range(1, len(stripped)):
        char = stripped[index]
        if escaped:
            escaped = False
        elif char == "\\":
            escaped = True
        elif char == quote:
            close_index = index
            break
    if close_index is None:
        raise ClientFailure("corrupt_env")
    trailer = stripped[close_index + 1 :].strip()
    if trailer and not trailer.startswith("#"):
        raise ClientFailure("corrupt_env")


def _target_name(name_part):
    stripped = name_part.strip()
    if stripped.startswith("export") and (
        len(stripped) == 6 or stripped[6].isspace()
    ):
        stripped = stripped[6:].strip()
    if not stripped:
        return "none"
    if any(quote in stripped for quote in ("'", '"')):
        if stripped.strip("'\"").casefold() == _TARGET_KEY_CF:
            return "ambiguous"
        return "none"
    if stripped.casefold() == _TARGET_KEY_CF:
        return "target"
    return "none"


def _update_hermes_env(raw, token):
    if raw is None:
        return (HERMES_ENV_KEY + "=" + token + "\n").encode("utf-8")
    had_bom = raw.startswith(b"\xef\xbb\xbf")
    body = raw[3:] if had_bom else raw
    if b"\x00" in body:
        raise ClientFailure("corrupt_env")
    try:
        text = body.decode("utf-8")
    except UnicodeDecodeError:
        raise ClientFailure("corrupt_env")
    if "\r" in text.replace("\r\n", ""):
        raise ClientFailure("corrupt_env")
    lines = _split_env_lines(text)
    target_index = None
    for index, (line_body, _ending) in enumerate(lines):
        stripped = line_body.lstrip(" \t")
        if not stripped or stripped.startswith("#") or "=" not in line_body:
            continue
        name_part, value_part = line_body.split("=", 1)
        _check_quoted_value(value_part)
        kind = _target_name(name_part)
        if kind == "ambiguous":
            raise ClientFailure("ambiguous_env_key")
        if kind == "target":
            if target_index is not None:
                raise ClientFailure("ambiguous_env_key")
            target_index = index
    new_line = HERMES_ENV_KEY + "=" + token
    if target_index is not None:
        lines[target_index] = (new_line, lines[target_index][1])
        text = "".join(line + line_ending for line, line_ending in lines)
    elif not lines:
        text = new_line + "\n"
    else:
        newline = "\r\n" if "\r\n" in text else "\n"
        if text.endswith("\n"):
            text = text + new_line + newline
        else:
            text = text + newline + new_line + newline
    content = text.encode("utf-8")
    if had_bom:
        content = b"\xef\xbb\xbf" + content
    return content


def _process_hermes(home, token, windows=None, env=None):
    if windows is None:
        windows = _is_windows()
    if env is None:
        env = os.environ
    explicit_override = bool(windows and env.get("HERMES_HOME"))
    if explicit_override:
        candidates = [Path(env["HERMES_HOME"])]
    elif windows:
        candidates = [
            home / "AppData" / "Local" / "hermes",
            home / ".hermes",
        ]
    else:
        candidates = [home / ".hermes"]
    hermes_dir = None
    for candidate in candidates:
        try:
            exists = (
                _ensure_safe_absolute_profile_dir(candidate)
                if explicit_override
                else _ensure_safe_profile_dir(candidate, home)
            )
        except ClientFailure as exc:
            return _client("failed", exc.reason)
        if exists:
            hermes_dir = candidate
            break
    if hermes_dir is None:
        return _client("skipped", "profile_missing")
    try:
        env_path = hermes_dir / ".env"
        raw = _read_optional_regular(env_path)
        content = _update_hermes_env(raw, token)
        _atomic_write(env_path, content)
        return _client("updated", "updated")
    except ClientFailure as exc:
        return _client("failed", exc.reason)
    except Exception:
        return _client("failed", "internal_error")


def _process_token_bar(home, token):
    token_bar_dir = home / ".config" / "token-bar"
    try:
        exists = _ensure_safe_profile_dir(token_bar_dir, home)
    except ClientFailure as exc:
        return _client("failed", exc.reason)
    if not exists:
        return _client("skipped", "profile_missing")
    try:
        _update_token_bar_credentials(
            token_bar_dir / "credentials.json", token
        )
        return _client("updated", "updated")
    except ClientFailure as exc:
        return _client("failed", exc.reason)
    except Exception:
        return _client("failed", "internal_error")


def _process_opencode(home, token):
    opencode_dir = home / ".local" / "share" / "opencode"
    try:
        exists = _ensure_safe_profile_dir(opencode_dir, home)
    except ClientFailure as exc:
        return _client("failed", exc.reason)
    if not exists:
        return _client("skipped", "profile_missing")
    try:
        _update_opencode_auth_json(opencode_dir / "auth.json", token)
        return _client("updated", "updated")
    except ClientFailure as exc:
        return _client("failed", exc.reason)
    except Exception:
        return _client("failed", "internal_error")


def _rune_override_active():
    if os.environ.get("OPENCODE_SERVER_URL", "").strip():
        return True
    for key, raw in os.environ.items():
        if key.startswith("OPENCODE_") and "CHANNEL" in key and "DISABLE" not in key:
            value = raw.strip()
            if value and value.casefold() not in _RUNE_DEFAULT_CHANNELS:
                return True
    return False


def _rune_state_dir(home, use_process_env):
    xdg = os.environ.get("XDG_STATE_HOME", "") if use_process_env else ""
    if xdg and os.path.isabs(xdg):
        return Path(os.path.abspath(xdg)) / "opencode"
    return home / ".local" / "state" / "opencode"


def _ensure_safe_absolute_dir(path):
    current = Path(path.parts[0])
    for part in path.parts[1:]:
        current = current / part
        info = _lstat_or_none(current)
        if info is None:
            return False
        if stat.S_ISLNK(info.st_mode):
            raise ClientFailure("symlink_refused")
        if not stat.S_ISDIR(info.st_mode):
            raise ClientFailure("not_a_directory")
    return True


def _parse_rune_url(url):
    match = _RUNE_URL_RE.fullmatch(url) if isinstance(url, str) else None
    if match is None:
        raise ClientFailure("invalid_service_registration")
    port = int(match.group(2))
    if not 1 <= port <= 65535:
        raise ClientFailure("invalid_service_registration")
    if match.group(1) == "127.0.0.1":
        return "127.0.0.1", port, socket.AF_INET
    return "::1", port, socket.AF_INET6


def _validate_rune_registration(data):
    password, pid, version = (
        data.get("password"), data.get("pid"), data.get("version")
    )
    if (
        not isinstance(password, str)
        or not password
        or len(password) > 4096
        or any(char in password for char in "\x00\r\n")
        or isinstance(pid, bool)
        or not isinstance(pid, int)
        or pid <= 0
        or not isinstance(version, str)
        or not version
        or len(version) > 512
    ):
        raise ClientFailure("invalid_service_registration")
    if "id" in data and (
        not isinstance(data["id"], str)
        or not data["id"]
        or len(data["id"]) > 512
    ):
        raise ClientFailure("invalid_service_registration")
    host, port, family = _parse_rune_url(data.get("url"))
    return {
        "password": password,
        "pid": pid,
        "version": version,
        "host": host,
        "port": port,
        "family": family,
    }


def _load_rune_registration(home, use_process_env):
    service_dir = _rune_state_dir(home, use_process_env)
    try:
        service_dir.relative_to(home)
    except ValueError:
        exists = _ensure_safe_absolute_dir(service_dir)
    else:
        exists = _ensure_safe_profile_dir(service_dir, home)
    if not exists:
        return None
    path = service_dir / "service.json"
    raw = _read_optional_regular(path)
    if raw is None:
        return None
    if os.name == "posix":
        info = _lstat_or_none(path)
        if info is None:
            return None
        if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) & 0o077:
            raise ClientFailure("unsafe_service_registration")
    return _validate_rune_registration(_parse_json_object(raw, "corrupt_json"))


class _PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(self, host, port, family, timeout, pid):
        super().__init__(host, port, timeout=timeout)
        self._family = family
        self._connect_attempted = False
        self._pid = pid

    def connect(self):
        if self._connect_attempted:
            raise ClientFailure("service_unavailable")
        self._connect_attempted = True
        sock = socket.socket(self._family, socket.SOCK_STREAM)
        try:
            sock.settimeout(self.timeout)
            sock.connect((self.host, self.port))
            _verify_rune_peer(sock, self._pid, self.timeout)
        except ClientFailure:
            sock.close()
            raise
        except Exception:
            sock.close()
            raise ClientFailure("service_unavailable")
        self.sock = sock


def _verify_rune_peer_linux(sock, pid, deadline):
    peer, local = sock.getpeername(), sock.getsockname()
    family = sock.family
    path = "/proc/net/tcp6" if family == socket.AF_INET6 else "/proc/net/tcp"

    def decode(value):
        raw = bytes.fromhex(value)
        if family == socket.AF_INET:
            return socket.inet_ntop(family, raw[::-1])
        raw = b"".join(raw[i:i + 4][::-1] for i in range(0, 16, 4))
        return socket.inet_ntop(family, raw)

    while True:
        inodes = set()
        try:
            with open(path, "r", encoding="ascii") as handle:
                next(handle, None)
                for line in handle:
                    fields = line.split()
                    if len(fields) < 10 or fields[3] != "01":
                        continue
                    lhex, lport = fields[1].split(":")
                    rhex, rport = fields[2].split(":")
                    if (decode(lhex) == peer[0] and int(lport, 16) == peer[1]
                            and decode(rhex) == local[0] and int(rport, 16) == local[1]):
                        inodes.add(fields[9])
            fd_dir = f"/proc/{pid}/fd"
            fds = os.listdir(fd_dir)
        except (OSError, ValueError):
            raise ClientFailure("service_unavailable")
        if len(inodes) == 1:
            inode = next(iter(inodes))
            for name in fds:
                try:
                    info = os.stat(f"{fd_dir}/{name}")
                except OSError:
                    continue
                if stat.S_ISSOCK(info.st_mode) and str(info.st_ino) == inode:
                    return
        if time.monotonic() >= deadline:
            raise ClientFailure("service_unavailable")
        time.sleep(0.01)


def _verify_rune_peer_darwin(sock, pid, deadline):
    import subprocess
    peer, local = sock.getpeername(), sock.getsockname()

    def endpoint(address):
        host = f"[{address[0]}]" if ":" in address[0] else address[0]
        return f"{host}:{address[1]}"

    expected = f"n{endpoint(peer)}->{endpoint(local)}"
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise ClientFailure("service_unavailable")
        try:
            result = subprocess.run(
                ["/usr/sbin/lsof", "-nP", "-a", "-p", str(pid), "-iTCP",
                 "-sTCP:ESTABLISHED", "-Fn"],
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                timeout=remaining, check=False,
            )
        except (OSError, subprocess.SubprocessError):
            raise ClientFailure("service_unavailable")
        if result.returncode == 0 and expected in result.stdout.decode(
                "ascii", "replace").splitlines():
            return
        time.sleep(min(0.05, max(0.0, deadline - time.monotonic())))


def _verify_rune_peer_windows(sock, pid, deadline):
    import ctypes
    import struct
    api = ctypes.WinDLL("iphlpapi", use_last_error=True).GetExtendedTcpTable
    api.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint32),
                    ctypes.c_int, ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
    api.restype = ctypes.c_uint32
    peer, local = sock.getpeername(), sock.getsockname()
    is_v6 = sock.family == socket.AF_INET6
    af = int(socket.AF_INET6 if is_v6 else socket.AF_INET)
    peer_ip = socket.inet_pton(af, peer[0].split("%")[0])
    local_ip = socket.inet_pton(af, local[0].split("%")[0])
    while True:
        size = ctypes.c_uint32(0)
        api(None, ctypes.byref(size), False, af, 5, 0)
        if size.value:
            buf = ctypes.create_string_buffer(size.value)
            actual = ctypes.c_uint32(size.value)
            rc = api(buf, ctypes.byref(actual), False, af, 5, 0)
            raw = buf.raw
            if rc == 0 and len(raw) >= 4:
                count = struct.unpack_from("<I", raw, 0)[0]
                offset, row_size = 4, (56 if is_v6 else 24)
                for _ in range(count):
                    if offset + row_size > len(raw):
                        break
                    if is_v6:
                        la, ra = raw[offset:offset + 16], raw[offset + 24:offset + 40]
                        lp = int.from_bytes(raw[offset + 20:offset + 24], "little")
                        rp = int.from_bytes(raw[offset + 44:offset + 48], "little")
                        state = int.from_bytes(raw[offset + 48:offset + 52], "little")
                        owner = int.from_bytes(raw[offset + 52:offset + 56], "little")
                    else:
                        state, la, lp, ra, rp, owner = struct.unpack_from(
                            "<IIIIII", raw, offset)
                        la, ra = la.to_bytes(4, "little"), ra.to_bytes(4, "little")
                    if (state == 5 and owner == pid and la == peer_ip
                            and ra == local_ip
                            and socket.ntohs(lp & 0xFFFF) == peer[1]
                            and socket.ntohs(rp & 0xFFFF) == local[1]):
                        return
                    offset += row_size
        if time.monotonic() >= deadline:
            raise ClientFailure("service_unavailable")
        time.sleep(0.01)


def _verify_rune_peer(sock, pid, timeout):
    deadline = time.monotonic() + min(timeout, 2.8)
    if sys.platform.startswith("linux"):
        _verify_rune_peer_linux(sock, pid, deadline)
    elif sys.platform == "darwin":
        _verify_rune_peer_darwin(sock, pid, deadline)
    elif os.name == "nt":
        _verify_rune_peer_windows(sock, pid, deadline)
    else:
        raise ClientFailure("service_unavailable")


class _RuneServiceClient:
    def __init__(self, registration):
        self.deadline = time.monotonic() + RUNE_TOTAL_TIMEOUT
        credentials = base64.b64encode(
            ("opencode:" + registration["password"]).encode("utf-8")
        ).decode("ascii")
        self._authorization = "Basic " + credentials
        self.connection = _PinnedHTTPConnection(
            registration["host"], registration["port"],
            registration["family"], RUNE_IO_TIMEOUT, registration["pid"],
        )

    def close(self):
        try:
            self.connection.close()
        except Exception:
            pass

    def request(self, method, path, payload=None):
        headers = {"Authorization": self._authorization, "Accept": "application/json"}
        body = None
        if payload is not None:
            body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
            headers["Content-Type"] = "application/json"
            headers["Content-Length"] = str(len(body))
        elif method == "POST":
            body = b""
            headers["Content-Length"] = "0"
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise ClientFailure("service_unavailable")
        timeout = min(RUNE_IO_TIMEOUT, remaining)
        try:
            if self.connection.sock is not None:
                self.connection.sock.settimeout(timeout)
            self.connection.timeout = timeout
            self.connection.request(method, path, body=body, headers=headers)
            response = self.connection.getresponse()
            status = response.status
            raw = response.read(RUNE_MAX_RESPONSE_BYTES + 1)
        except ClientFailure:
            raise
        except Exception:
            raise ClientFailure("service_unavailable")
        if len(raw) > RUNE_MAX_RESPONSE_BYTES:
            raise ClientFailure("service_protocol_error")
        return status, raw


def _rune_json_data(raw, reason, allow_direct=False):
    obj = _parse_json_object(raw, reason)
    data = obj.get("data") if "data" in obj else (obj if allow_direct else None)
    if not isinstance(data, dict):
        raise ClientFailure(reason)
    return data


def _rune_integration_missing(raw):
    obj = _parse_json_object(raw, "service_protocol_error")
    legacy = "name" in obj or "data" in obj
    tagged = "_tag" in obj or "integrationID" in obj
    if legacy and tagged:
        return False
    if tagged:
        message = obj.get("message")
        return (
            obj.get("_tag") == "IntegrationNotFoundError"
            and obj.get("integrationID") == PROVIDER_ID
            and isinstance(message, str)
            and bool(message)
        )
    if not legacy:
        return False
    data = obj.get("data")
    return (
        obj.get("name") == "IntegrationNotFoundError"
        and isinstance(data, dict)
        and data.get("integrationID") == PROVIDER_ID
    )


def _parse_rune_connections(raw):
    data = _rune_json_data(raw, "service_protocol_error")
    rows = data.get("connections")
    if (
        data.get("id") != PROVIDER_ID
        or not isinstance(rows, list)
        or len(rows) > 1024
    ):
        raise ClientFailure("service_protocol_error")
    parsed = []
    for row in rows:
        kind = row.get("type") if isinstance(row, dict) else None
        if not isinstance(kind, str) or not kind:
            raise ClientFailure("service_protocol_error")
        if kind == "credential":
            ident, method, label = (
                row.get("id"), row.get("method"), row.get("label")
            )
            if (
                not isinstance(ident, str)
                or not ident
                or len(ident) > 512
                or not isinstance(method, str)
                or not method
                or len(method) > 128
                or not isinstance(label, str)
                or len(label) > 1024
            ):
                raise ClientFailure("service_protocol_error")
            parsed.append((kind, ident, method))
        else:
            parsed.append((kind, None, None))
    return parsed


def _managed_rune_indices(rows, credential_id):
    managed = []
    for index, (kind, ident, method) in enumerate(rows):
        if kind == "credential" and ident == credential_id:
            if method != "key":
                raise ClientFailure("service_protocol_error")
            managed.append(index)
    if len(managed) > 1:
        raise ClientFailure("service_protocol_error")
    return managed


def _verify_rune_create_response(raw, credential_id, token):
    data = _rune_json_data(raw, "credential_rejected")
    value = data.get("value")
    if (
        data.get("id") != credential_id
        or data.get("integrationID") != PROVIDER_ID
        or data.get("active") is not True
        or not isinstance(value, dict)
        or value.get("type") != "key"
        or value.get("key") != token
    ):
        raise ClientFailure("credential_rejected")


def _apply_rune_service(client, registration, token):
    status, raw = client.request("GET", "/api/info")
    if status != 200:
        raise ClientFailure("service_unavailable")
    info = _rune_json_data(raw, "service_protocol_error", allow_direct=True)
    pid = info.get("pid")
    if (
        isinstance(pid, bool)
        or not isinstance(pid, int)
        or pid != registration["pid"]
        or not isinstance(info.get("version"), str)
        or info.get("version") != registration["version"]
    ):
        raise ClientFailure("service_mismatch")

    def get_connections():
        status, body = client.request("GET", "/api/integration/opencode-go")
        if status == 200:
            return _parse_rune_connections(body)
        if status == 404 and _rune_integration_missing(body):
            return None
        raise ClientFailure(
            "service_protocol_error" if status == 404 else "service_unavailable"
        )

    rows = get_connections()
    credential_id = RUNE_CREDENTIAL_PREFIX + hashlib.sha256(
        RUNE_CREDENTIAL_DOMAIN + token.encode("ascii")
    ).hexdigest()
    managed = [] if rows is None else _managed_rune_indices(rows, credential_id)
    if managed == [0]:
        return _client("updated", "updated")
    if managed:
        status, _body = client.request(
            "POST", f"/api/credential/{credential_id}/activate"
        )
        if status != 204:
            raise ClientFailure("activation_failed")
    else:
        payload = {
            "id": credential_id,
            "integrationID": PROVIDER_ID,
            "label": RUNE_LABEL,
            "value": {"type": "key", "key": token},
            "activate": True,
        }
        status, body = client.request("POST", "/api/credential", payload)
        if status == 409:
            raise ClientFailure("credential_conflict")
        if status != 200:
            raise ClientFailure("credential_rejected")
        _verify_rune_create_response(body, credential_id, token)
    rows_after = get_connections()
    if rows_after is None:
        raise ClientFailure("credential_unverified")
    try:
        after = _managed_rune_indices(rows_after, credential_id)
    except ClientFailure:
        raise ClientFailure("credential_unverified")
    if after != [0]:
        raise ClientFailure("credential_unverified")
    return _client("updated", "updated")


def apply_rune(home, token):
    """Update Rune's OpenCode Go selection via the local v2 service.

    Returns a fixed per-client report dict (``status``/``reason``). Invalid
    tokens are rejected before any filesystem or network IO. ``home=None``
    addresses the process home (honoring absolute ``XDG_STATE_HOME``); an
    explicit home never inherits process state or override variables.
    """
    if not _valid_token(token):
        return _client("skipped", "not_attempted")
    explicit_home = home is not None
    resolved_home = _resolve_home(home)
    try:
        if not explicit_home or resolved_home == _resolve_home(None):
            if _rune_override_active():
                raise ClientFailure("unsupported_override")
        registration = _load_rune_registration(
            resolved_home, not explicit_home
        )
        if registration is None:
            return _client("skipped", "profile_missing")
        client = _RuneServiceClient(registration)
        try:
            return _apply_rune_service(client, registration, token)
        finally:
            client.close()
    except ClientFailure as exc:
        return _client("failed", exc.reason)
    except Exception:
        return _client("failed", "internal_error")


def apply_key(token, home=None):
    """Validate ``token`` and update existing profiles under ``home``.

    ``home`` defaults to the current user's home directory. An explicit home
    keeps Rune's service registration isolated under that home, while the
    process default honors an absolute ``XDG_STATE_HOME``. Returns the fixed
    JSON-compatible report dict (including ``exit_code``); never echoes the
    token and never raises for rejected input or per-client failures.
    """
    if not _valid_token(token):
        return _invalid_report()
    process_default = home is None
    resolved_home = _resolve_home(home)
    pi_result, pi_dir_exists = _process_pi(resolved_home, token)
    gentle_result = _process_gentle(
        resolved_home, token, pi_result, pi_dir_exists
    )
    hermes_result = _process_hermes(resolved_home, token)
    token_bar_result = _process_token_bar(resolved_home, token)
    opencode_result = _process_opencode(resolved_home, token)
    rune_result = apply_rune(
        None if process_default else resolved_home, token
    )
    return _build_report(
        {
            "pi": pi_result,
            "gentle_shell": gentle_result,
            "hermes": hermes_result,
            "token_bar": token_bar_result,
            "opencode": opencode_result,
            "rune": rune_result,
        }
    )


def main(argv=None):
    """Stdin-only CLI entry point. Returns the process exit code."""
    args = sys.argv[1:] if argv is None else list(argv)
    if args:
        report = _invalid_report()
    else:
        token = _read_token(sys.stdin.buffer)
        if token is None:
            report = _invalid_report()
        else:
            try:
                report = apply_key(token)
            except Exception:
                report = _build_report(
                    {
                        "pi": _client("failed", "internal_error"),
                        "gentle_shell": _client("failed", "internal_error"),
                        "hermes": _client("failed", "internal_error"),
                        "token_bar": _client("failed", "internal_error"),
                        "opencode": _client("failed", "internal_error"),
                        "rune": _client("failed", "internal_error"),
                    }
                )
    sys.stdout.write(
        json.dumps(report, separators=(",", ":"), sort_keys=False) + "\n"
    )
    sys.stdout.flush()
    return report["exit_code"]


if __name__ == "__main__":
    sys.exit(main())
