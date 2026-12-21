"""Per-device OpenCode Go credential receiver.

Self-contained Python 3 standard-library module. It reads one selected token
from stdin, updates the existing credential stores of:
  - Pi agent profile          (~/.pi/agent/auth.json)
  - Gentle Shell agent home   (~/.gentle-shell/agent/auth.json), including
                              shared/linked Pi homes
  - Hermes profile            (~/.hermes/.env, OPENCODE_GO_API_KEY)
  - Token Bar preferences     (~/.config/token-bar/credentials.json,
                              opencodeGoKey)
  - OpenCode auth profile     (~/.local/share/opencode/auth.json,
                              opencode-go)

It never changes model/provider selection or OpenCode Zen credentials, never
makes network calls, never follows symlinks for writes, and never prints the
token. The documented callable for dispatch code is ``apply_key``; the CLI is
``main`` / ``python3 receiver.py < token``.
"""

import errno
import json
import math
import os
from pathlib import Path
import re
import stat
import sys
import tempfile


SCHEMA = "opencode-go-switcher.receiver.v2"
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


def _process_hermes(home, token):
    hermes_dir = home / ".hermes"
    try:
        exists = _ensure_safe_profile_dir(hermes_dir, home)
    except ClientFailure as exc:
        return _client("failed", exc.reason)
    if not exists:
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


def apply_key(token, home=None):
    """Validate ``token`` and update existing profiles under ``home``.

    ``home`` defaults to the current user's home directory. Returns the fixed
    JSON-compatible report dict (including ``exit_code``); never echoes the
    token and never raises for rejected input or per-client failures.
    """
    if not _valid_token(token):
        return _invalid_report()
    resolved_home = _resolve_home(home)
    pi_result, pi_dir_exists = _process_pi(resolved_home, token)
    gentle_result = _process_gentle(
        resolved_home, token, pi_result, pi_dir_exists
    )
    hermes_result = _process_hermes(resolved_home, token)
    token_bar_result = _process_token_bar(resolved_home, token)
    opencode_result = _process_opencode(resolved_home, token)
    return _build_report(
        {
            "pi": pi_result,
            "gentle_shell": gentle_result,
            "hermes": hermes_result,
            "token_bar": token_bar_result,
            "opencode": opencode_result,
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
                    }
                )
    sys.stdout.write(
        json.dumps(report, separators=(",", ":"), sort_keys=False) + "\n"
    )
    sys.stdout.flush()
    return report["exit_code"]


if __name__ == "__main__":
    sys.exit(main())
