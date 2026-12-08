#!/usr/bin/env python3
"""Stylish Hardware-Bound Desktop GUI frontend for A2Z Ai Toolkit.

Enforces Supabase username/password + 1-User-1-PC (HWID) authentication and
delegates all Android, ADB, Frida, and Google Play operations to the existing
toolkit scripts (tui_core.py, ultra0.py, pro_trial_stack.py, ultra_checkout.py).
"""
from __future__ import annotations

import argparse
import base64
from collections import deque
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys

if sys.stdout is None:
    sys.stdout = open(os.devnull, "w", encoding="utf-8")
if sys.stderr is None:
    sys.stderr = open(os.devnull, "w", encoding="utf-8")
from tempfile import TemporaryDirectory
import threading
import time
import webbrowser

from auth_service import (
    AuthConfigError,
    AuthSession,
    SupabaseClientConfig,
    compute_hwid,
    device_summary_label,
    load_client_config,
    login_with_hwid,
    logout_session,
    panel_create_user,
    panel_delete_user,
    panel_list_users,
    panel_reset_hwid,
    panel_set_active,
    panel_set_password,
    panel_set_validation_date,
    runtime_root,
    verify_active_session,
)
from device_diagnostics import (
    ConnectionStatus,
    inspect_connection,
    locate_adb,
    poll_connection,
)
import signal
from tui_core import (
    PRO_STACK_CHANGED_MARKER,
    PRO_STACK_LAUNCHED_MARKER,
    STAGES,
    account_picker_options,
    check_toolkit_update,
    cli_issue_outcome,
    command_for_step,
    mask_email,
    needs_setup,
    outcome_for_stage,
    parse_pro_stack_scan,
    read_fresh_report,
    readable_issue_line,
    redact_diagnostic,
    safe_launch_diagnostic,
    toolkit_build,
)
from ultra_checkout import (
    AFTER_LAUNCH,
    CHANGED,
    LAUNCHED,
    ULTRA,
    ULTRA_LABELS,
    approval_digest,
    parse_scan,
    review_text,
)


def kill_process_tree(child: subprocess.Popen) -> None:
    """Terminate a read-only child process and its descendants (never a checkout)."""
    if child.poll() is not None:
        return
    try:
        if os.name == "nt":
            subprocess.run(
                ["taskkill", "/PID", str(child.pid), "/T", "/F"],
                capture_output=True, text=True, timeout=8, check=False,
            )
        else:
            os.killpg(child.pid, signal.SIGTERM)
    finally:
        if child.poll() is None:
            child.kill()


def _python_runner() -> list[str]:
    """Return python executable for child scripts in source or frozen mode."""
    if not getattr(sys, "frozen", False):
        return [sys.executable]
    return [sys.executable, "--child-script"]


def _open_desktop_window(url: str) -> subprocess.Popen | None:
    candidates: list[str] = []
    if sys.platform == "win32":
        for env_key in ("ProgramFiles(x86)", "ProgramFiles", "LOCALAPPDATA"):
            base = os.environ.get(env_key, "")
            if base:
                candidates.extend([
                    str(Path(base) / "Microsoft" / "Edge" / "Application" / "msedge.exe"),
                    str(Path(base) / "Google" / "Chrome" / "Application" / "chrome.exe"),
                ])
    elif sys.platform == "darwin":
        candidates.extend([
            "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
            "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
        ])
    else:
        for name in ("google-chrome", "chromium", "chromium-browser", "microsoft-edge"):
            binary = shutil.which(name)
            if binary:
                candidates.append(binary)

    profile_root = Path(os.environ.get("LOCALAPPDATA") or Path.home()) / "A2Z-Ai-Toolkit" / "ui-window"
    try:
        profile_root.mkdir(parents=True, exist_ok=True)
    except OSError:
        profile_root = None

    for exe in candidates:
        if Path(exe).is_file():
            cmd = [
                exe,
                f"--app={url}",
                "--window-size=1220,820",
                "--no-first-run",
                "--no-default-browser-check",
                "--disable-extensions",
            ]
            if profile_root is not None:
                cmd.append(f"--user-data-dir={profile_root}")
            try:
                return subprocess.Popen(
                    cmd,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
            except OSError:
                continue

    webbrowser.open(url)
    return None


EXTERNAL_URLS = frozenset({
    "https://t.me/Whoiam31",
    "https://t.me/a2zsurveys",
    "https://t.me/a2zgameschat",
    "https://play.google.com/store/account/subscriptions",
})


def open_system_browser(url: str) -> dict:
    """Open an allowlisted HTTPS link in the user's default system browser."""
    cleaned = (url or "").strip()
    if cleaned not in EXTERNAL_URLS:
        return {"ok": False, "message": "URL is not in the external link allowlist."}
    try:
        if sys.platform == "win32" and hasattr(os, "startfile"):
            os.startfile(cleaned)  # type: ignore[attr-defined]
        else:
            webbrowser.open(cleaned)
    except Exception as exc:
        return {"ok": False, "message": f"Could not open browser: {exc}"}
    return {"ok": True}


class DesktopController:
    """Thread-safe state and subprocess controller for the Desktop GUI."""

    def __init__(self, repo: Path, *, hwid: str | None = None, client_config: SupabaseClientConfig | None = None) -> None:
        self.repo = repo.resolve()
        self.lock = threading.RLock()
        self.csrf_token = secrets.token_urlsafe(24)
        self.build = toolkit_build(self.repo)
        self.hwid = (hwid or compute_hwid()).lower()
        self.platform_label = device_summary_label()
        self.windows_mode = sys.platform == "win32"
        self.linux_mode = sys.platform == "linux"
        self.native_mode = sys.platform in ("darwin", "linux")

        self.config_error = ""
        if client_config is not None:
            self.auth_config: SupabaseClientConfig | None = client_config
        else:
            try:
                self.auth_config = load_client_config(self.repo)
            except AuthConfigError as exc:
                self.auth_config = None
                self.config_error = str(exc)

        self.session: AuthSession | None = None
        self.client_connected = False
        self.last_client_seen = time.monotonic()
        self.window_closed_at: float | None = None
        self.busy = False
        self.can_stop = False
        self._cancel_requested = False
        self._stoppable_child: subprocess.Popen | None = None
        self._started_at: float | None = None

        self.status_title = "Ready"
        self.status_message = "Select Check Device & Offers to inspect the connected Android instance without starting a purchase."
        self.status_tone = "ok"
        self.pro_state = "Ready"
        self.ultra_state = "Ready"
        self.update_message = ""

        self.connection = ConnectionStatus("disconnected")
        self._last_adb_poll = 0.0
        self.selected_account: str | None = None
        self.selected_device: str | None = None
        self.verified_account: str | None = None
        self.verified_device: str | None = None
        self._cached_accounts: list[str] = []
        self._cached_accounts_serial = ""

        self.step1_offers: list[dict] = []
        self.pro_review: list[dict] = []
        self._pro_context: tuple[str, str] | None = None
        self.ultra_review: dict | None = None
        self._ultra_context: tuple[str, str, str, str] | None = None
        self.debug_lines: deque[str] = deque(maxlen=250)

    def _log(self, line: str, serial: str | None = None) -> None:
        cleaned = redact_diagnostic(readable_issue_line(line), serial, source=line).strip()
        if cleaned:
            with self.lock:
                self.debug_lines.append(cleaned)

    def _refresh_auth_config_if_needed(self) -> None:
        if self.auth_config is not None:
            return
        try:
            cfg = load_client_config(self.repo)
            if cfg is not None:
                self.auth_config = cfg
                self.config_error = ""
        except AuthConfigError as exc:
            self.config_error = str(exc)

    def mark_client_heartbeat(self) -> None:
        with self.lock:
            self.client_connected = True
            self.last_client_seen = time.monotonic()
            self.window_closed_at = None

    def mark_window_closed(self) -> dict:
        with self.lock:
            self.window_closed_at = time.monotonic()
        return {"ok": True}

    def login(self, username: str, password: str) -> dict:
        self._refresh_auth_config_if_needed()
        if self.config_error:
            return {"ok": False, "code": "config_error", "message": self.config_error}
        if self.auth_config is None:
            return {
                "ok": False,
                "code": "unconfigured",
                "message": "Configure supabase_url and supabase_anon_key in config.local.json first.",
            }
        result = login_with_hwid(self.auth_config, username, password, hwid=self.hwid, device_label=self.platform_label)
        if not result.ok or result.session is None:
            return {"ok": False, "code": result.code, "message": result.message}
        with self.lock:
            self.session = result.session
        return {"ok": True}

    def logout(self) -> dict:
        with self.lock:
            if self.busy:
                return {"ok": False, "message": "Wait for the active operation to finish before signing out."}
            current = self.session
            cfg = self.auth_config
            self.session = None
        if cfg and current:
            logout_session(cfg, current)
        return {"ok": True}

    def require_live_session(self) -> tuple[bool, str]:
        """Re-verify operator account, expiry, and 1-PC HWID lock before starting any action."""
        with self.lock:
            cfg = self.auth_config
            current = self.session
        if cfg is None or current is None:
            return False, "Sign in is required before using toolkit controls."
        check = verify_active_session(cfg, current)
        if not check.ok or check.session is None:
            with self.lock:
                self.session = None
            return False, check.message
        with self.lock:
            self.session = check.session
        return True, ""

    def _poll_adb_if_idle(self) -> None:
        now = time.monotonic()
        with self.lock:
            if self.busy or (now - self._last_adb_poll) < 4.5:
                return
            self._last_adb_poll = now
        try:
            state = poll_connection()
        except Exception:
            state = ConnectionStatus("adb_error")
        with self.lock:
            self.connection = state

    def snapshot(self) -> dict:
        self._refresh_auth_config_if_needed()
        if self.session is not None:
            self._poll_adb_if_idle()
        with self.lock:
            authed = self.session is not None
            if not authed:
                return {
                    "authenticated": False,
                    "auth_configured": self.auth_config is not None and not self.config_error,
                    "version": self.build.version,
                    "hwid_prefix": self.hwid[:12],
                    "platform_label": self.platform_label,
                }
            elapsed = ""
            if self.busy and self._started_at is not None:
                elapsed = f"{max(0, int(time.monotonic() - self._started_at))}s"

            conn = self.connection
            if conn.state == "connected":
                dev_txt = "Connected (1 Android device)"
            elif conn.state == "multiple":
                dev_txt = f"Multiple devices ({len(conn.devices)}) — keep 1 connected"
            elif conn.state == "unauthorized":
                dev_txt = "Unauthorized — approve USB/ADB prompt on Android"
            elif conn.state == "offline":
                dev_txt = "Offline — restart emulator or reconnect ADB"
            elif conn.state == "adb_missing":
                dev_txt = "ADB not installed yet (Step 1 can prepare on Windows)"
            else:
                dev_txt = "Disconnected — start MuMu or connect Android"

            acc = self.selected_account or self.verified_account
            acc_txt = mask_email(acc) if acc else "Not checked"

            return {
                "authenticated": True,
                "auth_configured": True,
                "version": self.build.version,
                "username": self.session.username,
                "is_admin": bool(self.session.is_admin),
                "hwid_prefix": self.session.hwid_prefix,
                "expires_at": self.session.expires_at,
                "platform_label": self.platform_label,
                "windows_mode": self.windows_mode,
                "busy": self.busy,
                "can_stop": self.can_stop,
                "adb_state": conn.state,
                "device_label": dev_txt,
                "account_label": acc_txt,
                "status_title": self.status_title,
                "status_message": self.status_message,
                "status_tone": self.status_tone,
                "elapsed_text": elapsed,
                "pro_state": self.pro_state,
                "ultra_state": self.ultra_state,
                "update_message": self.update_message,
                "step1_offers": list(self.step1_offers),
                "pro_review": list(self.pro_review),
                "ultra_review": dict(self.ultra_review) if self.ultra_review else None,
                "ultra_products": [
                    {"sku": sku, "label": f"Ultra {label} · {sku}"}
                    for sku, label in ULTRA_LABELS.items()
                ],
                "debug_lines": list(self.debug_lines),
            }

    def _begin_job(self, title: str, message: str, *, stoppable: bool) -> bool:
        with self.lock:
            if self.busy:
                return False
            self.busy = True
            self.can_stop = stoppable
            self._cancel_requested = False
            self._stoppable_child = None
            self._started_at = time.monotonic()
            self.status_title = title
            self.status_message = message
            self.status_tone = "ok"
            return True

    def _end_job(self, title: str, message: str, *, tone: str = "ok") -> None:
        with self.lock:
            self.busy = False
            self.can_stop = False
            self._stoppable_child = None
            self._started_at = None
            self.status_title = title
            self.status_message = message
            self.status_tone = tone

    def stop_stoppable_job(self) -> dict:
        """Stop ONLY read-only scans/diagnostics; never force-kill an active paid checkout."""
        with self.lock:
            if not self.busy or not self.can_stop:
                return {"ok": False, "message": "Active operation cannot be force-stopped."}
            self._cancel_requested = True
            self.can_stop = False
            child = self._stoppable_child
            self.status_title = "Stopping check…"
            self.status_message = "Stopping read-only check. No checkout was opened."
        if child is not None:
            try:
                kill_process_tree(child)
            except (OSError, subprocess.TimeoutExpired):
                pass
        return {"ok": True}

    def _runtime_lookup(self, *lookup_args: str, timeout: int = 45, stoppable: bool = False) -> str:
        cmd = [*_python_runner(), str(self.repo / "scripts" / "runtime-lookup.py"), *lookup_args]
        env = {**os.environ, "PYTHONIOENCODING": "utf-8", "PYTHONUTF8": "1"}
        adb = locate_adb()
        if adb:
            env["ADB_PATH"] = adb
        group = ({"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP} if os.name == "nt" else {"start_new_session": True})
        child = subprocess.Popen(
            cmd, cwd=self.repo, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            stdin=subprocess.DEVNULL, text=True, encoding="utf-8", errors="replace", **group,
        )
        if stoppable:
            with self.lock:
                self._stoppable_child = child
                if self._cancel_requested:
                    kill_process_tree(child)
        try:
            stdout, _ = child.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            if stoppable:
                try:
                    kill_process_tree(child)
                except (OSError, subprocess.TimeoutExpired):
                    pass
            if child.poll() is None:
                child.kill()
            child.communicate()
            raise
        finally:
            if stoppable:
                with self.lock:
                    self._stoppable_child = None

        if child.returncode != 0:
            raise RuntimeError("runtime lookup failed")
        for line in reversed(stdout.splitlines()):
            if line.startswith("RUNTIME_RESULT:"):
                token = line.removeprefix("RUNTIME_RESULT:").strip()
                return base64.b64decode(token).decode("utf-8")
        raise RuntimeError("missing runtime result")

    def list_accounts(self) -> dict:
        ok, msg = self.require_live_session()
        if not ok:
            return {"ok": False, "message": msg}
        conn = poll_connection()
        if conn.state != "connected" or len(conn.devices) != 1:
            return {"ok": False, "message": "Connect exactly one authorized Android device before choosing an account."}
        serial = conn.devices[0]
        try:
            raw = self._runtime_lookup("play-accounts-existing", "--serial", serial, timeout=30)
            parsed = json.loads(raw) if raw else []
        except Exception:
            return {"ok": False, "message": "Could not inspect signed-in Google accounts on Android."}
        emails = [str(a).strip().lower() for a in parsed if isinstance(a, str) and "@" in a]
        choices = account_picker_options(emails)
        with self.lock:
            self._cached_accounts = [email for _, email in choices]
            self._cached_accounts_serial = serial
        return {
            "ok": True,
            "accounts": [{"masked": label} for label, _ in choices],
        }

    def select_account(self, index: int) -> dict:
        ok, msg = self.require_live_session()
        if not ok:
            return {"ok": False, "message": msg}
        with self.lock:
            if index < 0 or index >= len(self._cached_accounts):
                return {"ok": False, "message": "Invalid account selection."}
            chosen = self._cached_accounts[index]
            self.selected_account = chosen
            self.selected_device = self._cached_accounts_serial
            self.status_title = "Google Play account selected"
            self.status_message = f"Selected {mask_email(chosen)}. Run Check Device & Offers or your chosen tab."
        return {"ok": True}

    def start_mumu(self) -> dict:
        ok, msg = self.require_live_session()
        if not ok:
            return {"ok": False, "message": msg}
        if not self.windows_mode:
            return {"ok": False, "message": "MuMu startup helper is Windows-only."}
        if not self._begin_job("Starting MuMuPlayer…", "Launching existing MuMu Android instance and connecting ADB.", stoppable=False):
            return {"ok": False, "message": "Another step is already running."}

        def worker() -> None:
            try:
                self._runtime_lookup("start-mumu", timeout=190)
                self.connection = poll_connection()
                self._end_job("MuMu connected", "Android instance is online. Run Check Device & Offers to inspect plans.", tone="ok")
            except Exception:
                self._end_job("MuMu startup did not complete", "Open your intended MuMuPlayer instance manually, enable ADB, then retry.", tone="warn")

        threading.Thread(target=worker, daemon=True).start()
        return {"ok": True}
    # --- In-App Admin Panel Methods (strictly restricted to is_admin=True sessions) ---

    def _require_admin_session(self) -> tuple[SupabaseClientConfig | None, AuthSession | None, str]:
        ok, msg = self.require_live_session()
        if not ok:
            return None, None, msg
        with self.lock:
            cfg = self.auth_config
            sess = self.session
        if cfg is None or sess is None or not sess.is_admin:
            return None, None, "Only an administrator can access the Admin Panel."
        return cfg, sess, ""

    def admin_panel_list(self) -> dict:
        cfg, sess, err = self._require_admin_session()
        if err or cfg is None or sess is None:
            return {"ok": False, "message": err}
        try:
            users = panel_list_users(cfg, sess)
            return {"ok": True, "users": users}
        except (PermissionError, RuntimeError, ValueError) as exc:
            return {"ok": False, "message": str(exc)}

    def admin_panel_create(
        self,
        username: str,
        password: str,
        validation_date: str | None,
        notes: str = "",
        is_admin: bool = False,
    ) -> dict:
        cfg, sess, err = self._require_admin_session()
        if err or cfg is None or sess is None:
            return {"ok": False, "message": err}
        try:
            res = panel_create_user(
                cfg,
                sess,
                username,
                password,
                validation_date=validation_date,
                notes=notes,
                is_admin=is_admin,
            )
            return {"ok": True, "user": res}
        except (PermissionError, RuntimeError, ValueError) as exc:
            return {"ok": False, "message": str(exc)}

    def admin_panel_set_active(self, username: str, active: bool) -> dict:
        cfg, sess, err = self._require_admin_session()
        if err or cfg is None or sess is None:
            return {"ok": False, "message": err}
        try:
            panel_set_active(cfg, sess, username, active)
            return {"ok": True}
        except (PermissionError, RuntimeError, ValueError) as exc:
            return {"ok": False, "message": str(exc)}

    def admin_panel_set_validation_date(self, username: str, validation_date: str | None) -> dict:
        cfg, sess, err = self._require_admin_session()
        if err or cfg is None or sess is None:
            return {"ok": False, "message": err}
        try:
            panel_set_validation_date(cfg, sess, username, validation_date)
            return {"ok": True}
        except (PermissionError, RuntimeError, ValueError) as exc:
            return {"ok": False, "message": str(exc)}

    def admin_panel_reset_hwid(self, username: str) -> dict:
        cfg, sess, err = self._require_admin_session()
        if err or cfg is None or sess is None:
            return {"ok": False, "message": err}
        try:
            panel_reset_hwid(cfg, sess, username)
            return {"ok": True}
        except (PermissionError, RuntimeError, ValueError) as exc:
            return {"ok": False, "message": str(exc)}

    def admin_panel_set_password(self, username: str, password: str) -> dict:
        cfg, sess, err = self._require_admin_session()
        if err or cfg is None or sess is None:
            return {"ok": False, "message": err}
        try:
            panel_set_password(cfg, sess, username, password)
            return {"ok": True}
        except (PermissionError, RuntimeError, ValueError) as exc:
            return {"ok": False, "message": str(exc)}

    def admin_panel_delete(self, username: str) -> dict:
        cfg, sess, err = self._require_admin_session()
        if err or cfg is None or sess is None:
            return {"ok": False, "message": err}
        try:
            panel_delete_user(cfg, sess, username)
            return {"ok": True}
        except (PermissionError, RuntimeError, ValueError) as exc:
            return {"ok": False, "message": str(exc)}

    def diagnose_android(self) -> dict:
        ok, msg = self.require_live_session()
        if not ok:
            return {"ok": False, "message": msg}
        if not self._begin_job("Diagnosing Android…", "Running read-only ADB connection check.", stoppable=False):
            return {"ok": False, "message": "Another step is already running."}

        def worker() -> None:
            try:
                diag = inspect_connection()
                self.connection = poll_connection()
                for line in getattr(diag, "details", ()):
                    self._log(line)
                self._end_job(diag.headline, diag.guidance, tone="ok" if self.connection.state == "connected" else "warn")
            except Exception:
                self._end_job("Android diagnosis failed", "Verify Android SDK Platform-Tools (adb) and USB/emulator debugging.", tone="err")

        threading.Thread(target=worker, daemon=True).start()
        return {"ok": True}
    # --- In-App Admin Panel Methods (strictly restricted to is_admin=True sessions) ---

    def _require_admin_session(self) -> tuple[SupabaseClientConfig | None, AuthSession | None, str]:
        ok, msg = self.require_live_session()
        if not ok:
            return None, None, msg
        with self.lock:
            cfg = self.auth_config
            sess = self.session
        if cfg is None or sess is None or not sess.is_admin:
            return None, None, "Only an administrator can access the Admin Panel."
        return cfg, sess, ""

    def admin_panel_list(self) -> dict:
        cfg, sess, err = self._require_admin_session()
        if err or cfg is None or sess is None:
            return {"ok": False, "message": err}
        try:
            users = panel_list_users(cfg, sess)
            return {"ok": True, "users": users}
        except (PermissionError, RuntimeError, ValueError) as exc:
            return {"ok": False, "message": str(exc)}

    def admin_panel_create(
        self,
        username: str,
        password: str,
        validation_date: str | None,
        notes: str = "",
        is_admin: bool = False,
    ) -> dict:
        cfg, sess, err = self._require_admin_session()
        if err or cfg is None or sess is None:
            return {"ok": False, "message": err}
        try:
            res = panel_create_user(
                cfg,
                sess,
                username,
                password,
                validation_date=validation_date,
                notes=notes,
                is_admin=is_admin,
            )
            return {"ok": True, "user": res}
        except (PermissionError, RuntimeError, ValueError) as exc:
            return {"ok": False, "message": str(exc)}

    def admin_panel_set_active(self, username: str, active: bool) -> dict:
        cfg, sess, err = self._require_admin_session()
        if err or cfg is None or sess is None:
            return {"ok": False, "message": err}
        try:
            panel_set_active(cfg, sess, username, active)
            return {"ok": True}
        except (PermissionError, RuntimeError, ValueError) as exc:
            return {"ok": False, "message": str(exc)}

    def admin_panel_set_validation_date(self, username: str, validation_date: str | None) -> dict:
        cfg, sess, err = self._require_admin_session()
        if err or cfg is None or sess is None:
            return {"ok": False, "message": err}
        try:
            panel_set_validation_date(cfg, sess, username, validation_date)
            return {"ok": True}
        except (PermissionError, RuntimeError, ValueError) as exc:
            return {"ok": False, "message": str(exc)}

    def admin_panel_reset_hwid(self, username: str) -> dict:
        cfg, sess, err = self._require_admin_session()
        if err or cfg is None or sess is None:
            return {"ok": False, "message": err}
        try:
            panel_reset_hwid(cfg, sess, username)
            return {"ok": True}
        except (PermissionError, RuntimeError, ValueError) as exc:
            return {"ok": False, "message": str(exc)}

    def admin_panel_set_password(self, username: str, password: str) -> dict:
        cfg, sess, err = self._require_admin_session()
        if err or cfg is None or sess is None:
            return {"ok": False, "message": err}
        try:
            panel_set_password(cfg, sess, username, password)
            return {"ok": True}
        except (PermissionError, RuntimeError, ValueError) as exc:
            return {"ok": False, "message": str(exc)}

    def admin_panel_delete(self, username: str) -> dict:
        cfg, sess, err = self._require_admin_session()
        if err or cfg is None or sess is None:
            return {"ok": False, "message": err}
        try:
            panel_delete_user(cfg, sess, username)
            return {"ok": True}
        except (PermissionError, RuntimeError, ValueError) as exc:
            return {"ok": False, "message": str(exc)}

    def check_updates(self) -> dict:
        ok, msg = self.require_live_session()
        if not ok:
            return {"ok": False, "message": msg}

        def worker() -> None:
            status = check_toolkit_update(self.repo, self.build)
            with self.lock:
                self.update_message = status.message

        threading.Thread(target=worker, daemon=True).start()
        return {"ok": True}
    # --- In-App Admin Panel Methods (strictly restricted to is_admin=True sessions) ---

    def _require_admin_session(self) -> tuple[SupabaseClientConfig | None, AuthSession | None, str]:
        ok, msg = self.require_live_session()
        if not ok:
            return None, None, msg
        with self.lock:
            cfg = self.auth_config
            sess = self.session
        if cfg is None or sess is None or not sess.is_admin:
            return None, None, "Only an administrator can access the Admin Panel."
        return cfg, sess, ""

    def admin_panel_list(self) -> dict:
        cfg, sess, err = self._require_admin_session()
        if err or cfg is None or sess is None:
            return {"ok": False, "message": err}
        try:
            users = panel_list_users(cfg, sess)
            return {"ok": True, "users": users}
        except (PermissionError, RuntimeError, ValueError) as exc:
            return {"ok": False, "message": str(exc)}

    def admin_panel_create(
        self,
        username: str,
        password: str,
        validation_date: str | None,
        notes: str = "",
        is_admin: bool = False,
    ) -> dict:
        cfg, sess, err = self._require_admin_session()
        if err or cfg is None or sess is None:
            return {"ok": False, "message": err}
        try:
            res = panel_create_user(
                cfg,
                sess,
                username,
                password,
                validation_date=validation_date,
                notes=notes,
                is_admin=is_admin,
            )
            return {"ok": True, "user": res}
        except (PermissionError, RuntimeError, ValueError) as exc:
            return {"ok": False, "message": str(exc)}

    def admin_panel_set_active(self, username: str, active: bool) -> dict:
        cfg, sess, err = self._require_admin_session()
        if err or cfg is None or sess is None:
            return {"ok": False, "message": err}
        try:
            panel_set_active(cfg, sess, username, active)
            return {"ok": True}
        except (PermissionError, RuntimeError, ValueError) as exc:
            return {"ok": False, "message": str(exc)}

    def admin_panel_set_validation_date(self, username: str, validation_date: str | None) -> dict:
        cfg, sess, err = self._require_admin_session()
        if err or cfg is None or sess is None:
            return {"ok": False, "message": err}
        try:
            panel_set_validation_date(cfg, sess, username, validation_date)
            return {"ok": True}
        except (PermissionError, RuntimeError, ValueError) as exc:
            return {"ok": False, "message": str(exc)}

    def admin_panel_reset_hwid(self, username: str) -> dict:
        cfg, sess, err = self._require_admin_session()
        if err or cfg is None or sess is None:
            return {"ok": False, "message": err}
        try:
            panel_reset_hwid(cfg, sess, username)
            return {"ok": True}
        except (PermissionError, RuntimeError, ValueError) as exc:
            return {"ok": False, "message": str(exc)}

    def admin_panel_set_password(self, username: str, password: str) -> dict:
        cfg, sess, err = self._require_admin_session()
        if err or cfg is None or sess is None:
            return {"ok": False, "message": err}
        try:
            panel_set_password(cfg, sess, username, password)
            return {"ok": True}
        except (PermissionError, RuntimeError, ValueError) as exc:
            return {"ok": False, "message": str(exc)}

    def admin_panel_delete(self, username: str) -> dict:
        cfg, sess, err = self._require_admin_session()
        if err or cfg is None or sess is None:
            return {"ok": False, "message": err}
        try:
            panel_delete_user(cfg, sess, username)
            return {"ok": True}
        except (PermissionError, RuntimeError, ValueError) as exc:
            return {"ok": False, "message": str(exc)}

    def start_step(self, step: int, *, approved: bool = False) -> dict:
        ok, msg = self.require_live_session()
        if not ok:
            return {"ok": False, "message": msg}
        if step not in range(5):
            return {"ok": False, "message": "Unsupported step number."}
        paid = step >= 2
        if paid and not approved:
            return {"ok": False, "message": "Paid steps require explicit user approval before launching."}

        with self.lock:
            account = self.selected_account or self.verified_account
            device = self.selected_device or self.verified_device
        if paid and (not account or not device):
            return {
                "ok": False,
                "message": "Run Check Device & Offers (or Choose account) first so the Android device and Google Play account are verified.",
            }

        label = STAGES[step].label
        if not self._begin_job(
            f"Running Step {step} — {label}",
            "Opening Google Play checkout (cannot stop mid-transaction)." if paid else "Inspecting Android environment and offers (no checkout).",
            stoppable=not paid,
        ):
            return {"ok": False, "message": "Another operation is already running."}

        def worker() -> None:
            run_lines: list[str] = []
            try:
                if not self.native_mode and needs_setup():
                    self._log("Preparing Frida 16.5.9 and ADB environment…")
                    setup_cmd = [*_python_runner(), str(self.repo / "setup_env.py")]
                    rc = self._stream_subprocess(setup_cmd, stoppable=not paid, collector=run_lines)
                    if self._cancel_requested:
                        self._end_job("Check stopped", "Cancelled read-only check. No checkout started.", tone="warn")
                        return
                    if rc != 0:
                        self._end_job("Setup did not finish", "Open Technical log to inspect the setup issue. No checkout started.", tone="err")
                        return

                started = time.time()
                if step == 0 and getattr(sys, "frozen", False) and self.windows_mode:
                    conn_now = poll_connection()
                    if conn_now.state != "connected" or len(conn_now.devices) != 1:
                        self._end_job(
                            "Connect one Android device first",
                            "Start MuMu or connect one authorized ADB device before running Step 0.",
                            tone="warn",
                        )
                        return
                    cmd = [*_python_runner(), str(self.repo / "ultra0.py"), "--check", "--serial", conn_now.devices[0]]
                else:
                    cmd = command_for_step(step, self.repo, account=account, device=device if paid else None)
                    if getattr(sys, "frozen", False) and cmd and cmd[0] == sys.executable:
                        cmd = [*_python_runner(), *cmd[1:]]

                report = None
                if self.linux_mode or "--catalog-only" in cmd or paid:
                    with TemporaryDirectory(prefix="a2z-desktop-") as tmp:
                        result_file = Path(tmp) / "result.json"
                        rc = self._stream_subprocess([*cmd, "--result-file", str(result_file)], stoppable=not paid, collector=run_lines)
                        if rc == 0 and step > 0 and not self._cancel_requested and result_file.is_file():
                            try:
                                data = json.loads(result_file.read_text(encoding="utf-8"))
                                if isinstance(data, dict) and isinstance(data.get("status"), str):
                                    report = data
                            except (OSError, ValueError):
                                pass
                else:
                    rc = self._stream_subprocess(cmd, stoppable=not paid, collector=run_lines)
                    report = read_fresh_report(self.repo / "ultra0-report", step, started, expected_account=account)

                if self._cancel_requested:
                    self._end_job("Check stopped", "Cancelled read-only check. No checkout was opened.", tone="warn")
                    return

                outcome = outcome_for_stage(step, rc, report)
                if rc != 0 or outcome.code in ("missing_report", "tool_error"):
                    outcome = cli_issue_outcome(run_lines, step) or outcome

                if step == 1 and isinstance(report, dict) and report.get("status") == "listed":
                    detected = str(report.get("detected_play_account") or "").strip().lower()
                    conn = poll_connection()
                    with self.lock:
                        self.connection = conn
                        if detected and "@" in detected:
                            self.verified_account = detected
                        if conn.state == "connected" and len(conn.devices) == 1:
                            self.verified_device = conn.devices[0]
                        rows = []
                        for item in report.get("offers", []) or []:
                            if isinstance(item, dict):
                                phase = "$0 first phase" if str(item.get("micros")) == "0" else (str(item.get("formatted") or "Paid monthly"))
                                rows.append({
                                    "product": str(item.get("product") or ""),
                                    "period": str(item.get("period") or ""),
                                    "phase": phase,
                                })
                        self.step1_offers = rows

                tone = "ok" if outcome.code in ("listed", "environment_ok") else ("warn" if paid else "err")
                self._end_job(outcome.title, outcome.instruction, tone=tone)
            except Exception as exc:
                self._log(safe_launch_diagnostic(exc))
                self._end_job(
                    "Could not complete step",
                    "Check Android connection and Technical log. Verify Google Play before retrying any paid step.",
                    tone="err",
                )

        threading.Thread(target=worker, daemon=True).start()
        return {"ok": True}
    # --- In-App Admin Panel Methods (strictly restricted to is_admin=True sessions) ---

    def _require_admin_session(self) -> tuple[SupabaseClientConfig | None, AuthSession | None, str]:
        ok, msg = self.require_live_session()
        if not ok:
            return None, None, msg
        with self.lock:
            cfg = self.auth_config
            sess = self.session
        if cfg is None or sess is None or not sess.is_admin:
            return None, None, "Only an administrator can access the Admin Panel."
        return cfg, sess, ""

    def admin_panel_list(self) -> dict:
        cfg, sess, err = self._require_admin_session()
        if err or cfg is None or sess is None:
            return {"ok": False, "message": err}
        try:
            users = panel_list_users(cfg, sess)
            return {"ok": True, "users": users}
        except (PermissionError, RuntimeError, ValueError) as exc:
            return {"ok": False, "message": str(exc)}

    def admin_panel_create(
        self,
        username: str,
        password: str,
        validation_date: str | None,
        notes: str = "",
        is_admin: bool = False,
    ) -> dict:
        cfg, sess, err = self._require_admin_session()
        if err or cfg is None or sess is None:
            return {"ok": False, "message": err}
        try:
            res = panel_create_user(
                cfg,
                sess,
                username,
                password,
                validation_date=validation_date,
                notes=notes,
                is_admin=is_admin,
            )
            return {"ok": True, "user": res}
        except (PermissionError, RuntimeError, ValueError) as exc:
            return {"ok": False, "message": str(exc)}

    def admin_panel_set_active(self, username: str, active: bool) -> dict:
        cfg, sess, err = self._require_admin_session()
        if err or cfg is None or sess is None:
            return {"ok": False, "message": err}
        try:
            panel_set_active(cfg, sess, username, active)
            return {"ok": True}
        except (PermissionError, RuntimeError, ValueError) as exc:
            return {"ok": False, "message": str(exc)}

    def admin_panel_set_validation_date(self, username: str, validation_date: str | None) -> dict:
        cfg, sess, err = self._require_admin_session()
        if err or cfg is None or sess is None:
            return {"ok": False, "message": err}
        try:
            panel_set_validation_date(cfg, sess, username, validation_date)
            return {"ok": True}
        except (PermissionError, RuntimeError, ValueError) as exc:
            return {"ok": False, "message": str(exc)}

    def admin_panel_reset_hwid(self, username: str) -> dict:
        cfg, sess, err = self._require_admin_session()
        if err or cfg is None or sess is None:
            return {"ok": False, "message": err}
        try:
            panel_reset_hwid(cfg, sess, username)
            return {"ok": True}
        except (PermissionError, RuntimeError, ValueError) as exc:
            return {"ok": False, "message": str(exc)}

    def admin_panel_set_password(self, username: str, password: str) -> dict:
        cfg, sess, err = self._require_admin_session()
        if err or cfg is None or sess is None:
            return {"ok": False, "message": err}
        try:
            panel_set_password(cfg, sess, username, password)
            return {"ok": True}
        except (PermissionError, RuntimeError, ValueError) as exc:
            return {"ok": False, "message": str(exc)}

    def admin_panel_delete(self, username: str) -> dict:
        cfg, sess, err = self._require_admin_session()
        if err or cfg is None or sess is None:
            return {"ok": False, "message": err}
        try:
            panel_delete_user(cfg, sess, username)
            return {"ok": True}
        except (PermissionError, RuntimeError, ValueError) as exc:
            return {"ok": False, "message": str(exc)}

    def _stream_subprocess(self, command: list[str], *, stoppable: bool, collector: list[str]) -> int:
        env = {**os.environ, "PYTHONIOENCODING": "utf-8", "PYTHONUTF8": "1", "EPLUS_TUI": "1"}
        adb = locate_adb()
        if adb:
            env["ADB_PATH"] = adb
        group = ({"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP} if os.name == "nt" else {"start_new_session": True})
        with subprocess.Popen(
            command, cwd=self.repo, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            stdin=subprocess.PIPE, text=True, encoding="utf-8", errors="replace", bufsize=1, **group,
        ) as child:
            if stoppable:
                with self.lock:
                    self._stoppable_child = child
                    if self._cancel_requested:
                        kill_process_tree(child)
            if child.stdout:
                for raw in child.stdout:
                    line = raw.rstrip("\r\n")
                    collector.append(line)
                    if not line.startswith("EPLUS_"):
                        self._log(line)
            return child.wait()

    def _verify_active_play_profile(self) -> tuple[str, str]:
        with self.lock:
            expected_dev = self.selected_device or ""
            expected_acc = self.selected_account or ""
        raw = self._runtime_lookup("active-play-profile", *(["--serial", expected_dev] if expected_dev else []), "--close-apps", stoppable=True)
        profile = json.loads(raw) if raw else {}
        if not isinstance(profile, dict) or profile.get("status") != "ready":
            raise RuntimeError(str(profile.get("status") or "account_unverified"))
        serial = str(profile.get("serial") or "").strip()
        account = str(profile.get("account") or "").strip().lower()
        if not re.fullmatch(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}", account) or not serial:
            raise RuntimeError("account_unverified")
        if expected_dev and serial != expected_dev:
            raise RuntimeError("device_mismatch")
        if expected_acc and account != expected_acc.lower():
            raise RuntimeError("account_mismatch")
        with self.lock:
            self.verified_account = account
            self.verified_device = serial
        return serial, account

    def pro_scan(self) -> dict:
        ok, msg = self.require_live_session()
        if not ok:
            return {"ok": False, "message": msg}
        if not self._begin_job("Scanning Pro offers…", "Checking active Play account and querying zero-price first-phase trials (no checkout).", stoppable=True):
            return {"ok": False, "message": "Another operation is already running."}
        with self.lock:
            self.pro_state = "Scanning"
            self.pro_review = []

        def worker() -> None:
            try:
                serial, account = self._verify_active_play_profile()
                cmd = [*_python_runner(), str(self.repo / "pro_trial_stack.py"), "--serial", serial, "--account", account, "--scan"]
                lines: list[str] = []
                rc = self._stream_subprocess(cmd, stoppable=True, collector=lines)
                if self._cancel_requested:
                    with self.lock:
                        self.pro_state = "Ready"
                    self._end_job("Pro · Scan stopped", "Read-only scan cancelled. No checkout opened.", tone="warn")
                    return
                joined = "\n".join(lines)
                trials = parse_pro_stack_scan(joined) if rc == 0 else None
                if trials is None:
                    with self.lock:
                        self.pro_state = "Failed"
                    issue = cli_issue_outcome(lines, 1)
                    self._end_job(
                        issue.title if issue else "Pro · Scan failed",
                        (issue.instruction if issue else "Check Google One, ADB, and Frida.") + " No checkout opened.",
                        tone="err",
                    )
                    return
                if not trials:
                    with self.lock:
                        self.pro_state = "Completed"
                    self._end_job("Pro · No zero-price offers observed", "No zero-price introductory Pro trials were returned for this account.", tone="ok")
                    return

                formatted = []
                for item in trials:
                    phases = item.get("phases") or []
                    intro = phases[0].get("formatted", "$0.00") + " / " + phases[0].get("period", "") if phases else "$0 first phase"
                    renewal = phases[1].get("formatted", "") + " / " + phases[1].get("period", "") if len(phases) > 1 else "See Google Play"
                    formatted.append({"product": item["product"], "intro": intro.strip(" /"), "renewal": renewal.strip(" /")})
                with self.lock:
                    self.pro_review = formatted
                    self._pro_context = (serial, account)
                    self.pro_state = "Review"
                self._end_job(f"Pro · {len(formatted)} offer(s) ready for review", "Review your selection in the Pro tab before requesting checkout.", tone="ok")
            except Exception as exc:
                if self._cancel_requested:
                    with self.lock:
                        self.pro_state = "Ready"
                    self._end_job("Pro · Scan stopped", "Read-only scan cancelled. No checkout opened.", tone="warn")
                    return
                with self.lock:
                    self.pro_state = "Failed"
                code = str(exc)
                issue = cli_issue_outcome([f"EPLUS_ISSUE:{code}"], 1) if code.isidentifier() else None
                self._end_job(
                    issue.title if issue else "Pro · Could not verify Play profile",
                    (issue.instruction if issue else "Open Google Play on Android, confirm your account, and retry.") + " No checkout started.",
                    tone="err",
                )

        threading.Thread(target=worker, daemon=True).start()
        return {"ok": True}
    # --- In-App Admin Panel Methods (strictly restricted to is_admin=True sessions) ---

    def _require_admin_session(self) -> tuple[SupabaseClientConfig | None, AuthSession | None, str]:
        ok, msg = self.require_live_session()
        if not ok:
            return None, None, msg
        with self.lock:
            cfg = self.auth_config
            sess = self.session
        if cfg is None or sess is None or not sess.is_admin:
            return None, None, "Only an administrator can access the Admin Panel."
        return cfg, sess, ""

    def admin_panel_list(self) -> dict:
        cfg, sess, err = self._require_admin_session()
        if err or cfg is None or sess is None:
            return {"ok": False, "message": err}
        try:
            users = panel_list_users(cfg, sess)
            return {"ok": True, "users": users}
        except (PermissionError, RuntimeError, ValueError) as exc:
            return {"ok": False, "message": str(exc)}

    def admin_panel_create(
        self,
        username: str,
        password: str,
        validation_date: str | None,
        notes: str = "",
        is_admin: bool = False,
    ) -> dict:
        cfg, sess, err = self._require_admin_session()
        if err or cfg is None or sess is None:
            return {"ok": False, "message": err}
        try:
            res = panel_create_user(
                cfg,
                sess,
                username,
                password,
                validation_date=validation_date,
                notes=notes,
                is_admin=is_admin,
            )
            return {"ok": True, "user": res}
        except (PermissionError, RuntimeError, ValueError) as exc:
            return {"ok": False, "message": str(exc)}

    def admin_panel_set_active(self, username: str, active: bool) -> dict:
        cfg, sess, err = self._require_admin_session()
        if err or cfg is None or sess is None:
            return {"ok": False, "message": err}
        try:
            panel_set_active(cfg, sess, username, active)
            return {"ok": True}
        except (PermissionError, RuntimeError, ValueError) as exc:
            return {"ok": False, "message": str(exc)}

    def admin_panel_set_validation_date(self, username: str, validation_date: str | None) -> dict:
        cfg, sess, err = self._require_admin_session()
        if err or cfg is None or sess is None:
            return {"ok": False, "message": err}
        try:
            panel_set_validation_date(cfg, sess, username, validation_date)
            return {"ok": True}
        except (PermissionError, RuntimeError, ValueError) as exc:
            return {"ok": False, "message": str(exc)}

    def admin_panel_reset_hwid(self, username: str) -> dict:
        cfg, sess, err = self._require_admin_session()
        if err or cfg is None or sess is None:
            return {"ok": False, "message": err}
        try:
            panel_reset_hwid(cfg, sess, username)
            return {"ok": True}
        except (PermissionError, RuntimeError, ValueError) as exc:
            return {"ok": False, "message": str(exc)}

    def admin_panel_set_password(self, username: str, password: str) -> dict:
        cfg, sess, err = self._require_admin_session()
        if err or cfg is None or sess is None:
            return {"ok": False, "message": err}
        try:
            panel_set_password(cfg, sess, username, password)
            return {"ok": True}
        except (PermissionError, RuntimeError, ValueError) as exc:
            return {"ok": False, "message": str(exc)}

    def admin_panel_delete(self, username: str) -> dict:
        cfg, sess, err = self._require_admin_session()
        if err or cfg is None or sess is None:
            return {"ok": False, "message": err}
        try:
            panel_delete_user(cfg, sess, username)
            return {"ok": True}
        except (PermissionError, RuntimeError, ValueError) as exc:
            return {"ok": False, "message": str(exc)}

    def pro_cancel(self) -> dict:
        with self.lock:
            self.pro_review = []
            self._pro_context = None
            if not self.busy:
                self.pro_state = "Ready"
                self.status_title = "Pro · Review cancelled"
                self.status_message = "No checkout opened."
        return {"ok": True}

    def pro_launch(self, approved: list[str]) -> dict:
        ok, msg = self.require_live_session()
        if not ok:
            return {"ok": False, "message": msg}
        cleaned = [str(p).strip() for p in approved if isinstance(p, str) and str(p).strip()]
        with self.lock:
            ctx = self._pro_context
        if not cleaned or ctx is None:
            return {"ok": False, "message": "Scan and review Pro offers first."}
        serial, account = ctx
        if not self._begin_job("Opening Google Play Pro checkout…", "Requesting checkout on Android (cannot stop mid-launch).", stoppable=False):
            return {"ok": False, "message": "Another operation is already running."}
        with self.lock:
            self.pro_review = []
            self._pro_context = None
            self.pro_state = "Opening..."

        def worker() -> None:
            lines: list[str] = []
            cmd = [*_python_runner(), str(self.repo / "pro_trial_stack.py"), "--serial", serial, "--account", account, "--launch", "--approved", ",".join(cleaned)]
            rc = self._stream_subprocess(cmd, stoppable=False, collector=lines)
            if rc == 0 and PRO_STACK_LAUNCHED_MARKER in lines:
                with self.lock:
                    self.pro_state = "Completed"
                self._end_job(
                    "Pro · Checkout opened on Android",
                    "Review items, amount due today, and renewal dates in Google Play before tapping Subscribe yourself.",
                    tone="warn",
                )
            elif PRO_STACK_CHANGED_MARKER in lines:
                with self.lock:
                    self.pro_state = "Failed"
                self._end_job("Pro · Offers changed since review", "No checkout opened. Run a fresh scan and review the updated list.", tone="warn")
            else:
                with self.lock:
                    self.pro_state = "Failed"
                self._end_job("Pro · Checkout outcome unknown", "Check Google Play subscriptions before retrying.", tone="err")

        threading.Thread(target=worker, daemon=True).start()
        return {"ok": True}
    # --- In-App Admin Panel Methods (strictly restricted to is_admin=True sessions) ---

    def _require_admin_session(self) -> tuple[SupabaseClientConfig | None, AuthSession | None, str]:
        ok, msg = self.require_live_session()
        if not ok:
            return None, None, msg
        with self.lock:
            cfg = self.auth_config
            sess = self.session
        if cfg is None or sess is None or not sess.is_admin:
            return None, None, "Only an administrator can access the Admin Panel."
        return cfg, sess, ""

    def admin_panel_list(self) -> dict:
        cfg, sess, err = self._require_admin_session()
        if err or cfg is None or sess is None:
            return {"ok": False, "message": err}
        try:
            users = panel_list_users(cfg, sess)
            return {"ok": True, "users": users}
        except (PermissionError, RuntimeError, ValueError) as exc:
            return {"ok": False, "message": str(exc)}

    def admin_panel_create(
        self,
        username: str,
        password: str,
        validation_date: str | None,
        notes: str = "",
        is_admin: bool = False,
    ) -> dict:
        cfg, sess, err = self._require_admin_session()
        if err or cfg is None or sess is None:
            return {"ok": False, "message": err}
        try:
            res = panel_create_user(
                cfg,
                sess,
                username,
                password,
                validation_date=validation_date,
                notes=notes,
                is_admin=is_admin,
            )
            return {"ok": True, "user": res}
        except (PermissionError, RuntimeError, ValueError) as exc:
            return {"ok": False, "message": str(exc)}

    def admin_panel_set_active(self, username: str, active: bool) -> dict:
        cfg, sess, err = self._require_admin_session()
        if err or cfg is None or sess is None:
            return {"ok": False, "message": err}
        try:
            panel_set_active(cfg, sess, username, active)
            return {"ok": True}
        except (PermissionError, RuntimeError, ValueError) as exc:
            return {"ok": False, "message": str(exc)}

    def admin_panel_set_validation_date(self, username: str, validation_date: str | None) -> dict:
        cfg, sess, err = self._require_admin_session()
        if err or cfg is None or sess is None:
            return {"ok": False, "message": err}
        try:
            panel_set_validation_date(cfg, sess, username, validation_date)
            return {"ok": True}
        except (PermissionError, RuntimeError, ValueError) as exc:
            return {"ok": False, "message": str(exc)}

    def admin_panel_reset_hwid(self, username: str) -> dict:
        cfg, sess, err = self._require_admin_session()
        if err or cfg is None or sess is None:
            return {"ok": False, "message": err}
        try:
            panel_reset_hwid(cfg, sess, username)
            return {"ok": True}
        except (PermissionError, RuntimeError, ValueError) as exc:
            return {"ok": False, "message": str(exc)}

    def admin_panel_set_password(self, username: str, password: str) -> dict:
        cfg, sess, err = self._require_admin_session()
        if err or cfg is None or sess is None:
            return {"ok": False, "message": err}
        try:
            panel_set_password(cfg, sess, username, password)
            return {"ok": True}
        except (PermissionError, RuntimeError, ValueError) as exc:
            return {"ok": False, "message": str(exc)}

    def admin_panel_delete(self, username: str) -> dict:
        cfg, sess, err = self._require_admin_session()
        if err or cfg is None or sess is None:
            return {"ok": False, "message": err}
        try:
            panel_delete_user(cfg, sess, username)
            return {"ok": True}
        except (PermissionError, RuntimeError, ValueError) as exc:
            return {"ok": False, "message": str(exc)}

    def ultra_scan(self, product: str) -> dict:
        ok, msg = self.require_live_session()
        if not ok:
            return {"ok": False, "message": msg}
        if product not in ULTRA_LABELS:
            return {"ok": False, "message": "Select a supported Ultra plan."}
        if not self._begin_job("Scanning Ultra bundle…", "Verifying Play account and bundle pricing (no checkout opened).", stoppable=True):
            return {"ok": False, "message": "Another operation is already running."}
        with self.lock:
            self.ultra_state = "Scanning"
            self.ultra_review = None

        def worker() -> None:
            try:
                serial, account = self._verify_active_play_profile()
                cmd = [*_python_runner(), str(self.repo / "ultra_checkout.py"), "--serial", serial, "--account", account, "--product", product, "--scan"]
                lines: list[str] = []
                rc = self._stream_subprocess(cmd, stoppable=True, collector=lines)
                if self._cancel_requested:
                    with self.lock:
                        self.ultra_state = "Ready"
                    self._end_job("Ultra · Scan stopped", "Read-only scan cancelled. No checkout opened.", tone="warn")
                    return
                joined = "\n".join(lines)
                rows = parse_scan(joined) if rc == 0 else None
                if not rows or rows[-1].get("product") != product:
                    with self.lock:
                        self.ultra_state = "Failed"
                    issue = cli_issue_outcome(lines, 1)
                    self._end_job(
                        issue.title if issue else "Ultra · No verified bundle offer",
                        (issue.instruction if issue else "Check account, device, and Ultra availability in Google One.") + " No checkout opened.",
                        tone="err",
                    )
                    return
                tok = approval_digest(rows)
                summary = review_text(rows, mask_email(account))
                with self.lock:
                    self._ultra_context = (serial, account, product, tok)
                    self.ultra_review = {"token": tok, "product": product, "summary": summary}
                    self.ultra_state = "Review"
                self._end_job("Ultra · Review required", "Review the bundle items and monthly price in the approval dialog.", tone="warn")
            except Exception as exc:
                if self._cancel_requested:
                    with self.lock:
                        self.ultra_state = "Ready"
                    self._end_job("Ultra · Scan stopped", "Read-only scan cancelled. No checkout opened.", tone="warn")
                    return
                with self.lock:
                    self.ultra_state = "Failed"
                self._end_job("Ultra · Scan could not complete", "Check Google Play account and Android connection. No checkout opened.", tone="err")

        threading.Thread(target=worker, daemon=True).start()
        return {"ok": True}
    # --- In-App Admin Panel Methods (strictly restricted to is_admin=True sessions) ---

    def _require_admin_session(self) -> tuple[SupabaseClientConfig | None, AuthSession | None, str]:
        ok, msg = self.require_live_session()
        if not ok:
            return None, None, msg
        with self.lock:
            cfg = self.auth_config
            sess = self.session
        if cfg is None or sess is None or not sess.is_admin:
            return None, None, "Only an administrator can access the Admin Panel."
        return cfg, sess, ""

    def admin_panel_list(self) -> dict:
        cfg, sess, err = self._require_admin_session()
        if err or cfg is None or sess is None:
            return {"ok": False, "message": err}
        try:
            users = panel_list_users(cfg, sess)
            return {"ok": True, "users": users}
        except (PermissionError, RuntimeError, ValueError) as exc:
            return {"ok": False, "message": str(exc)}

    def admin_panel_create(
        self,
        username: str,
        password: str,
        validation_date: str | None,
        notes: str = "",
        is_admin: bool = False,
    ) -> dict:
        cfg, sess, err = self._require_admin_session()
        if err or cfg is None or sess is None:
            return {"ok": False, "message": err}
        try:
            res = panel_create_user(
                cfg,
                sess,
                username,
                password,
                validation_date=validation_date,
                notes=notes,
                is_admin=is_admin,
            )
            return {"ok": True, "user": res}
        except (PermissionError, RuntimeError, ValueError) as exc:
            return {"ok": False, "message": str(exc)}

    def admin_panel_set_active(self, username: str, active: bool) -> dict:
        cfg, sess, err = self._require_admin_session()
        if err or cfg is None or sess is None:
            return {"ok": False, "message": err}
        try:
            panel_set_active(cfg, sess, username, active)
            return {"ok": True}
        except (PermissionError, RuntimeError, ValueError) as exc:
            return {"ok": False, "message": str(exc)}

    def admin_panel_set_validation_date(self, username: str, validation_date: str | None) -> dict:
        cfg, sess, err = self._require_admin_session()
        if err or cfg is None or sess is None:
            return {"ok": False, "message": err}
        try:
            panel_set_validation_date(cfg, sess, username, validation_date)
            return {"ok": True}
        except (PermissionError, RuntimeError, ValueError) as exc:
            return {"ok": False, "message": str(exc)}

    def admin_panel_reset_hwid(self, username: str) -> dict:
        cfg, sess, err = self._require_admin_session()
        if err or cfg is None or sess is None:
            return {"ok": False, "message": err}
        try:
            panel_reset_hwid(cfg, sess, username)
            return {"ok": True}
        except (PermissionError, RuntimeError, ValueError) as exc:
            return {"ok": False, "message": str(exc)}

    def admin_panel_set_password(self, username: str, password: str) -> dict:
        cfg, sess, err = self._require_admin_session()
        if err or cfg is None or sess is None:
            return {"ok": False, "message": err}
        try:
            panel_set_password(cfg, sess, username, password)
            return {"ok": True}
        except (PermissionError, RuntimeError, ValueError) as exc:
            return {"ok": False, "message": str(exc)}

    def admin_panel_delete(self, username: str) -> dict:
        cfg, sess, err = self._require_admin_session()
        if err or cfg is None or sess is None:
            return {"ok": False, "message": err}
        try:
            panel_delete_user(cfg, sess, username)
            return {"ok": True}
        except (PermissionError, RuntimeError, ValueError) as exc:
            return {"ok": False, "message": str(exc)}

    def ultra_launch(self, token: str, product: str) -> dict:
        ok, msg = self.require_live_session()
        if not ok:
            return {"ok": False, "message": msg}
        with self.lock:
            ctx = self._ultra_context
            self.ultra_review = None
            self._ultra_context = None
        if ctx is None or ctx[2] != product or ctx[3] != token:
            return {"ok": False, "message": "Ultra bundle approval expired. Scan again to review current pricing."}
        serial, account, _, approved_tok = ctx
        if not self._begin_job("Opening Ultra checkout…", "Requesting paid Google Play checkout on Android (cannot stop mid-launch).", stoppable=False):
            return {"ok": False, "message": "Another operation is already running."}
        with self.lock:
            self.ultra_state = "Opening..."

        def worker() -> None:
            lines: list[str] = []
            cmd = [
                *_python_runner(), str(self.repo / "ultra_checkout.py"),
                "--serial", serial, "--account", account, "--product", product, "--approve", approved_tok,
            ]
            rc = self._stream_subprocess(cmd, stoppable=False, collector=lines)
            if rc == 0 and LAUNCHED in lines:
                with self.lock:
                    self.ultra_state = "Completed"
                self._end_job("Ultra · Checkout opened", AFTER_LAUNCH, tone="warn")
            elif CHANGED in lines:
                with self.lock:
                    self.ultra_state = "Failed"
                self._end_job("Ultra · Offers changed", "No checkout opened. Run this step again to review updated bundle pricing.", tone="warn")
            else:
                with self.lock:
                    self.ultra_state = "Failed"
                self._end_job("Ultra · Checkout not confirmed", "Check Google Play subscriptions and order history before retrying.", tone="err")

        threading.Thread(target=worker, daemon=True).start()
        return {"ok": True}

    # --- In-App Admin Panel Methods (strictly restricted to is_admin=True sessions) ---

    def _require_admin_session(self) -> tuple[SupabaseClientConfig | None, AuthSession | None, str]:
        ok, msg = self.require_live_session()
        if not ok:
            return None, None, msg
        with self.lock:
            cfg = self.auth_config
            sess = self.session
        if cfg is None or sess is None or not sess.is_admin:
            return None, None, "Only an administrator can access the Admin Panel."
        return cfg, sess, ""

    def admin_panel_list(self) -> dict:
        cfg, sess, err = self._require_admin_session()
        if err or cfg is None or sess is None:
            return {"ok": False, "message": err}
        try:
            users = panel_list_users(cfg, sess)
            return {"ok": True, "users": users}
        except (PermissionError, RuntimeError, ValueError) as exc:
            return {"ok": False, "message": str(exc)}

    def admin_panel_create(
        self,
        username: str,
        password: str,
        validation_date: str | None,
        notes: str = "",
        is_admin: bool = False,
    ) -> dict:
        cfg, sess, err = self._require_admin_session()
        if err or cfg is None or sess is None:
            return {"ok": False, "message": err}
        try:
            res = panel_create_user(
                cfg,
                sess,
                username,
                password,
                validation_date=validation_date,
                notes=notes,
                is_admin=is_admin,
            )
            return {"ok": True, "user": res}
        except (PermissionError, RuntimeError, ValueError) as exc:
            return {"ok": False, "message": str(exc)}

    def admin_panel_set_active(self, username: str, active: bool) -> dict:
        cfg, sess, err = self._require_admin_session()
        if err or cfg is None or sess is None:
            return {"ok": False, "message": err}
        try:
            panel_set_active(cfg, sess, username, active)
            return {"ok": True}
        except (PermissionError, RuntimeError, ValueError) as exc:
            return {"ok": False, "message": str(exc)}

    def admin_panel_set_validation_date(self, username: str, validation_date: str | None) -> dict:
        cfg, sess, err = self._require_admin_session()
        if err or cfg is None or sess is None:
            return {"ok": False, "message": err}
        try:
            panel_set_validation_date(cfg, sess, username, validation_date)
            return {"ok": True}
        except (PermissionError, RuntimeError, ValueError) as exc:
            return {"ok": False, "message": str(exc)}

    def admin_panel_reset_hwid(self, username: str) -> dict:
        cfg, sess, err = self._require_admin_session()
        if err or cfg is None or sess is None:
            return {"ok": False, "message": err}
        try:
            panel_reset_hwid(cfg, sess, username)
            return {"ok": True}
        except (PermissionError, RuntimeError, ValueError) as exc:
            return {"ok": False, "message": str(exc)}

    def admin_panel_set_password(self, username: str, password: str) -> dict:
        cfg, sess, err = self._require_admin_session()
        if err or cfg is None or sess is None:
            return {"ok": False, "message": err}
        try:
            panel_set_password(cfg, sess, username, password)
            return {"ok": True}
        except (PermissionError, RuntimeError, ValueError) as exc:
            return {"ok": False, "message": str(exc)}

    def admin_panel_delete(self, username: str) -> dict:
        cfg, sess, err = self._require_admin_session()
        if err or cfg is None or sess is None:
            return {"ok": False, "message": err}
        try:
            panel_delete_user(cfg, sess, username)
            return {"ok": True}
        except (PermissionError, RuntimeError, ValueError) as exc:
            return {"ok": False, "message": str(exc)}


def create_http_server(controller: DesktopController, html_template: str) -> ThreadingHTTPServer:
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args) -> None:
            return

        def _send_json(self, data: dict, status: int = 200) -> None:
            raw = json.dumps(data).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:
            if self.path.partition("?")[0] != "/":
                self.send_error(HTTPStatus.NOT_FOUND)
                return
            controller.mark_client_heartbeat()
            rendered = html_template.replace("__CSRF_TOKEN__", controller.csrf_token).encode("utf-8")
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(rendered)))
            self.end_headers()
            self.wfile.write(rendered)

        def do_POST(self) -> None:
            if self.headers.get("X-A2Z-Token") != controller.csrf_token:
                self._send_json({"ok": False, "message": "Invalid workstation CSRF token."}, 403)
                return
            length = min(int(self.headers.get("Content-Length", "0") or 0), 65_536)
            try:
                body = json.loads(self.rfile.read(length).decode("utf-8")) if length else {}
            except ValueError:
                self._send_json({"ok": False, "message": "Malformed JSON payload."}, 400)
                return

            route = self.path.partition("?")[0]
            if route == "/api/window_closed":
                self._send_json(controller.mark_window_closed())
                return
            controller.mark_client_heartbeat()
            if route == "/api/state":
                self._send_json(controller.snapshot())
            elif route == "/api/login":
                self._send_json(controller.login(str(body.get("username", "")), str(body.get("password", ""))))
            elif route == "/api/logout":
                self._send_json(controller.logout())
            elif route == "/api/run_step":
                self._send_json(controller.start_step(int(body.get("step", 1)), approved=bool(body.get("approved"))))
            elif route == "/api/stop":
                self._send_json(controller.stop_stoppable_job())
            elif route == "/api/diagnose":
                self._send_json(controller.diagnose_android())
            elif route == "/api/start_mumu":
                self._send_json(controller.start_mumu())
            elif route == "/api/check_updates":
                self._send_json(controller.check_updates())
            elif route == "/api/list_accounts":
                self._send_json(controller.list_accounts())
            elif route == "/api/select_account":
                self._send_json(controller.select_account(int(body.get("index", -1))))
            elif route == "/api/pro_scan":
                self._send_json(controller.pro_scan())
            elif route == "/api/pro_cancel":
                self._send_json(controller.pro_cancel())
            elif route == "/api/pro_launch":
                approved = body.get("approved")
                self._send_json(controller.pro_launch(approved if isinstance(approved, list) else []))
            elif route == "/api/ultra_scan":
                self._send_json(controller.ultra_scan(str(body.get("product", ULTRA))))
            elif route == "/api/ultra_launch":
                self._send_json(controller.ultra_launch(str(body.get("token", "")), str(body.get("product", ""))))
            elif route == "/api/open_url":
                self._send_json(open_system_browser(str(body.get("url", ""))))
            elif route == "/api/admin/list":
                self._send_json(controller.admin_panel_list())
            elif route == "/api/admin/create":
                self._send_json(controller.admin_panel_create(
                    str(body.get("username", "")),
                    str(body.get("password", "")),
                    body.get("validation_date"),
                    notes=str(body.get("notes", "")),
                    is_admin=bool(body.get("is_admin", False)),
                ))
            elif route == "/api/admin/set_active":
                self._send_json(controller.admin_panel_set_active(
                    str(body.get("username", "")),
                    bool(body.get("active")),
                ))
            elif route == "/api/admin/set_validation_date":
                self._send_json(controller.admin_panel_set_validation_date(
                    str(body.get("username", "")),
                    body.get("validation_date"),
                ))
            elif route == "/api/admin/reset_hwid":
                self._send_json(controller.admin_panel_reset_hwid(str(body.get("username", ""))))
            elif route == "/api/admin/set_password":
                self._send_json(controller.admin_panel_set_password(
                    str(body.get("username", "")),
                    str(body.get("password", "")),
                ))
            elif route == "/api/admin/delete":
                self._send_json(controller.admin_panel_delete(str(body.get("username", ""))))
            else:
                self._send_json({"ok": False, "message": "Unknown endpoint."}, 404)

    return ThreadingHTTPServer(("127.0.0.1", 0), Handler)


def _dispatch_frozen_child(argv: list[str]) -> int:
    """Allow a PyInstaller bundle without external python to execute bundled helper scripts."""
    import runpy
    root = runtime_root()
    script_path = Path(argv[0]).resolve()
    for entry in (str(script_path.parent), str(root)):
        if entry not in sys.path:
            sys.path.insert(0, entry)
    sys.argv = [str(script_path), *argv[1:]]
    runpy.run_path(str(script_path), run_name="__main__")
    return 0


def main(argv: list[str] | None = None) -> int:
    raw_args = list(sys.argv[1:] if argv is None else argv)
    if len(raw_args) >= 2 and raw_args[0] == "--child-script":
        return _dispatch_frozen_child(raw_args[1:])

    parser = argparse.ArgumentParser(description="A2Z Ai Toolkit Desktop GUI")
    parser.add_argument("--no-browser", action="store_true", help="Start local loopback server without opening a window")
    args = parser.parse_args(raw_args)

    root = runtime_root()
    html_path = root / "assets" / "ui" / "desktop.html"
    if not html_path.is_file():
        print("Error: assets/ui/desktop.html is missing.", file=sys.stderr)
        return 1

    html_template = html_path.read_text(encoding="utf-8")
    controller = DesktopController(root)
    server = create_http_server(controller, html_template)
    port = server.server_address[1]
    url = f"http://127.0.0.1:{port}/"
    print(f"A2Z Ai Toolkit Desktop UI listening on {url}")

    if args.no_browser:
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            if controller.busy and controller.can_stop:
                controller.stop_stoppable_job()
            server.server_close()
        return 0

    server_thread = threading.Thread(target=server.serve_forever, daemon=True)
    server_thread.start()
    try:
        try:
            import webview  # type: ignore[import-not-found]
            use_native_webview = True
        except Exception:
            use_native_webview = False

        if use_native_webview:
            webview.create_window(
                "A2Z Ai Toolkit",
                url,
                width=1240,
                height=840,
                min_size=(900, 620),
                background_color="#0c0e12",
            )
            webview.start()
        else:
            # Fallback when pywebview is unavailable on non-Windows hosts
            launch_time = time.monotonic()
            _open_desktop_window(url)
            while True:
                time.sleep(0.5)
                now = time.monotonic()
                with controller.lock:
                    connected = controller.client_connected
                    last_seen = controller.last_client_seen
                    closed_at = controller.window_closed_at
                if not connected:
                    if (now - launch_time) > 60.0:
                        break
                    continue
                if closed_at is not None and (now - closed_at) >= 2.5:
                    break
                if (now - last_seen) > 35.0 and not controller.busy:
                    break

        while controller.busy and not controller.can_stop:
            time.sleep(0.5)
    except KeyboardInterrupt:
        pass
    except Exception as exc:
        if sys.platform == "win32" and getattr(sys, "frozen", False):
            try:
                import ctypes
                ctypes.windll.user32.MessageBoxW(0, f"Could not open A2Z Ai Toolkit window:\n{exc}", "A2Z Ai Toolkit", 0x10)
            except Exception:
                pass
        raise
    finally:
        if controller.busy and controller.can_stop:
            controller.stop_stoppable_job()
        server.shutdown()
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
