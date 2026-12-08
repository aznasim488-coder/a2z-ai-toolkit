"""Shared ADB root detection and command execution supporting direct root, su, and vu.

Some Android emulators omit or block ``su`` (``su: inaccessible or not found``)
and instead provide root elevation by entering ``adb shell`` and invoking ``vu``
(either ``vu -c <cmd>``, piped ``adb shell vu``, or an interactive ``adb shell``
session that sends ``vu`` before running privileged commands).
"""
from __future__ import annotations

import re
import shlex
import subprocess
import time
from typing import Callable


BEGIN_MARKER = "__A2Z_ROOT_BEGIN__"
_END_RE = re.compile(r"__A2Z_ROOT_END__:(\d+)")


def build_vu_framed_script(command: str) -> str:
    """Build a single-line POSIX script that runs *command* only if uid=0.

    Splits the BEGIN and END markers inside ``printf`` format arguments so
    interactive TTY command echo never contains the literal marker tokens.
    """
    quoted = shlex.quote(command)
    return (
        "printf '__A2Z_ROOT_%s__\\n' 'BEGIN'; "
        f"case \"$(id 2>/dev/null)\" in *uid=0*) sh -c {quoted}; __a2z_rc=$? ;; *) __a2z_rc=126 ;; esac; "
        "printf '\\n__A2Z_ROOT_%s__:%s\\n' 'END' \"$__a2z_rc\""
    )


def parse_framed_output(raw: str) -> tuple[bool, int, str]:
    """Extract ``(framed_ok, exit_code, clean_stdout)`` from a framed vu session."""
    if not raw:
        return False, 127, ""
    normalized = raw.replace("\r\n", "\n").replace("\r", "\n")
    start = normalized.find(BEGIN_MARKER)
    if start < 0:
        return False, 127, ""
    rest = normalized[start + len(BEGIN_MARKER):]
    if rest.startswith("\n"):
        rest = rest[1:]
    match = _END_RE.search(rest)
    if match is None:
        return False, 127, ""
    payload = rest[:match.start()].strip()
    return True, int(match.group(1)), payload


def run_interactive_vu(
    adb_path: str,
    serial: str | None,
    command: str,
    *,
    use_pty: bool = True,
    timeout: float = 15.0,
    step_delay: float = 0.2,
) -> tuple[bool, int, str, str]:
    """Open ``adb shell``, send ``vu``, then execute *command* inside ``root:/ #``."""
    adb_cmd = [adb_path]
    if serial:
        adb_cmd.extend(["-s", serial])
    adb_cmd.append("shell")
    if use_pty:
        adb_cmd.append("-tt")

    proc = subprocess.Popen(
        adb_cmd,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        assert proc.stdin is not None
        proc.stdin.write(b"vu\n")
        proc.stdin.flush()
        if step_delay > 0:
            time.sleep(step_delay)
        payload_bytes = (build_vu_framed_script(command) + "\nexit\nexit\n").encode("utf-8")
        stdout_bytes, stderr_bytes = proc.communicate(payload_bytes, timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.communicate()
        raise
    except BrokenPipeError:
        stdout_bytes, stderr_bytes = proc.communicate(timeout=timeout)

    stdout_txt = (stdout_bytes or b"").decode("utf-8", "ignore")
    stderr_txt = (stderr_bytes or b"").decode("utf-8", "ignore").strip()
    framed_ok, rc, clean_out = parse_framed_output(stdout_txt)
    return framed_ok, rc, clean_out, stderr_txt


def detect_root_mode(
    sh_fn: Callable[..., str],
    *,
    adb_path: str | None = None,
    serial: str | None = None,
    try_adb_root: bool = True,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> tuple[str | None, str]:
    """Detect how uid=0 can be reached on the selected Android transport.

    Returns ``(mode, note_message)`` where *mode* is one of:
    ``"direct"``, ``"su"``, ``"vu_c"``, ``"vu_pipe"``, ``"vu_tty"``,
    ``"vu_interactive"``, or ``None``.
    """
    def _plain_id() -> str:
        try:
            return sh_fn("shell", "id", timeout=15)
        except Exception:
            return ""

    if "uid=0" in _plain_id():
        return "direct", ""

    if try_adb_root:
        try:
            sh_fn("root", timeout=20)
            sleep_fn(2)
            if "uid=0" in _plain_id():
                return "direct", "Successfully enabled adb root"
        except Exception:
            pass

    try:
        if "uid=0" in sh_fn("shell", "su -c id", timeout=15):
            return "su", ""
    except Exception:
        pass

    try:
        if "uid=0" in sh_fn("shell", "vu -c id </dev/null", timeout=10):
            return "vu_c", "Root enabled via vu -c"
    except Exception:
        pass

    try:
        raw = sh_fn(
            "shell",
            "vu",
            timeout=12,
            check=False,
            input_text=build_vu_framed_script("id") + "\nexit\n",
        )
        framed_ok, rc, out = parse_framed_output(raw)
        if framed_ok and rc == 0 and "uid=0" in out:
            return "vu_pipe", "Root enabled via adb shell vu"
    except Exception:
        pass

    if adb_path:
        for mode_name, use_pty in (("vu_tty", True), ("vu_interactive", False)):
            try:
                framed_ok, rc, out, _ = run_interactive_vu(
                    adb_path,
                    serial,
                    "id",
                    use_pty=use_pty,
                    timeout=15,
                )
                if framed_ok and rc == 0 and "uid=0" in out:
                    return mode_name, "Root enabled via interactive adb shell + vu"
            except Exception:
                continue

    return None, ""


def exec_with_root_mode(
    mode: str,
    command: str,
    sh_fn: Callable[..., str],
    *,
    adb_path: str | None = None,
    serial: str | None = None,
    timeout: float = 60,
    check: bool = False,
) -> str:
    """Execute *command* as uid=0 using a previously detected root *mode*."""
    if mode == "direct":
        return sh_fn("shell", command, timeout=timeout, check=check)
    if mode == "su":
        return sh_fn("shell", "su -c " + shlex.quote(command), timeout=timeout, check=check)
    if mode == "vu_c":
        return sh_fn("shell", "vu -c " + shlex.quote(command) + " </dev/null", timeout=timeout, check=check)
    if mode == "vu_pipe":
        raw = sh_fn(
            "shell",
            "vu",
            timeout=timeout,
            check=False,
            input_text=build_vu_framed_script(command) + "\nexit\n",
        )
        framed_ok, rc, out = parse_framed_output(raw)
        if check and (not framed_ok or rc != 0):
            raise RuntimeError(f"Root command via vu failed (exit {rc})")
        return out
    if mode in ("vu_tty", "vu_interactive"):
        if not adb_path:
            if check:
                raise RuntimeError("ADB path is required for interactive vu root shell")
            return ""
        framed_ok, rc, out, stderr_txt = run_interactive_vu(
            adb_path,
            serial,
            command,
            use_pty=(mode == "vu_tty"),
            timeout=timeout,
        )
        if check and (not framed_ok or rc != 0):
            raise RuntimeError((stderr_txt or f"Root command via interactive vu failed (exit {rc})")[:300])
        return out
    raise ValueError(f"Unsupported root mode: {mode}")
