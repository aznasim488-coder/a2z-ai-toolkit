"""Supabase 1-User-1-PC (HWID-bound) authentication client and admin helpers.

Raw hardware identifiers are hashed one-way with SHA-256 and never logged,
printed, or transmitted in plaintext. No Google Play or Android logic lives here.
"""
from __future__ import annotations

import base64
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

HWID_SALT = "a2z-ai-toolkit-hwid-v1"
HWID_RE = re.compile(r"^[0-9a-f]{64}$")
USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,48}$")
HTTPS_SUPABASE_RE = re.compile(r"^https://[A-Za-z0-9.-]+(?::\d+)?$")


class AuthConfigError(RuntimeError):
    """Raised when Supabase URL or key configuration is missing or unsafe."""


@dataclass(frozen=True)
class SupabaseClientConfig:
    url: str
    anon_key: str


@dataclass(frozen=True)
class SupabaseAdminConfig:
    url: str
    service_role_key: str


@dataclass(frozen=True)
class AuthSession:
    username: str
    session_token: str
    hwid: str
    expires_at: str | None = None
    newly_bound: bool = False
    is_admin: bool = False

    @property
    def hwid_prefix(self) -> str:
        return "ANY-PC" if self.is_admin else self.hwid[:12]


@dataclass(frozen=True)
class AuthResult:
    ok: bool
    code: str
    message: str
    session: AuthSession | None = None


def runtime_root(repo: Path | None = None) -> Path:
    """Resolve configuration directory for both normal runs and PyInstaller builds."""
    if repo is not None:
        return repo.resolve()
    if getattr(sys, "frozen", False):
        bundle_dir = Path(getattr(sys, "_MEIPASS", Path(sys.executable).resolve().parent))
        return bundle_dir
    return Path(__file__).resolve().parent


def _jwt_role(token: str) -> str:
    """Inspect a Supabase JWT payload offline to prevent bundling service_role keys."""
    parts = token.strip().split(".")
    if len(parts) != 3:
        return ""
    payload = parts[1]
    padding = "=" * (-len(payload) % 4)
    try:
        raw = base64.urlsafe_b64decode(payload + padding)
        data = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return ""
    return str(data.get("role", "")) if isinstance(data, dict) else ""


def is_service_role_key(key: str) -> bool:
    cleaned = key.strip()
    if cleaned.startswith("sb_secret_"):
        return True
    return _jwt_role(cleaned) == "service_role"


def normalize_supabase_url(url: str) -> str:
    cleaned = url.strip().rstrip("/")
    if not HTTPS_SUPABASE_RE.fullmatch(cleaned):
        raise AuthConfigError("Supabase URL must use HTTPS (e.g. https://<project>.supabase.co).")
    return cleaned


def _parse_dotenv(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    if not path.is_file():
        return values
    for raw_line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, val = line.partition("=")
        cleaned_val = val.strip()
        if len(cleaned_val) >= 2 and cleaned_val[0] == cleaned_val[-1] and cleaned_val[0] in ("'", '"'):
            cleaned_val = cleaned_val[1:-1]
        values[key.strip()] = cleaned_val
    return values


def load_client_config(repo: Path | None = None) -> SupabaseClientConfig | None:
    """Load public Supabase URL + anon key from environment or config.local.json."""
    root = runtime_root(repo)
    candidates = [root / "config.local.json"]
    if getattr(sys, "frozen", False):
        exe_dir = Path(sys.executable).resolve().parent / "config.local.json"
        if exe_dir not in candidates:
            candidates.insert(0, exe_dir)

    url = os.environ.get("A2Z_SUPABASE_URL", "").strip()
    anon_key = os.environ.get("A2Z_SUPABASE_ANON_KEY", "").strip()

    if not (url and anon_key):
        for cfg_path in candidates:
            if cfg_path.is_file():
                try:
                    data = json.loads(cfg_path.read_text(encoding="utf-8"))
                except (OSError, ValueError) as exc:
                    raise AuthConfigError("config.local.json contains invalid JSON.") from exc
                if not isinstance(data, dict):
                    raise AuthConfigError("config.local.json must contain a JSON object.")
                if "supabase_service_role_key" in data or "service_role_key" in data:
                    raise AuthConfigError(
                        "Remove service_role_key from config.local.json. Client builds may only contain supabase_anon_key."
                    )
                url = url or str(data.get("supabase_url", "")).strip()
                anon_key = anon_key or str(data.get("supabase_anon_key", "")).strip()
                if url and anon_key:
                    break

    if not (url and anon_key):
        for env_name in (".env", ".env.local"):
            env_vals = _parse_dotenv(root / env_name)
            url = url or env_vals.get("A2Z_SUPABASE_URL", "").strip()
            anon_key = anon_key or env_vals.get("A2Z_SUPABASE_ANON_KEY", "").strip()
            if url and anon_key:
                break

    if not url and not anon_key:
        return None
    if not url or not anon_key:
        raise AuthConfigError("Both Supabase URL and Supabase anon key are required.")
    if is_service_role_key(anon_key):
        raise AuthConfigError(
            "Refusing to use a service_role secret key as the client anon key. Use your public anon key."
        )
    return SupabaseClientConfig(url=normalize_supabase_url(url), anon_key=anon_key)


def load_admin_config(repo: Path | None = None, *, url: str = "", service_key: str = "") -> SupabaseAdminConfig:
    """Load admin Supabase URL + service_role key from arguments, env, or .env.admin."""
    root = runtime_root(repo)
    env_vals: dict[str, str] = {}
    for env_name in (".env.admin", ".env.local", ".env"):
        for k, v in _parse_dotenv(root / env_name).items():
            env_vals.setdefault(k, v)

    resolved_url = (url or os.environ.get("A2Z_SUPABASE_URL", "") or env_vals.get("A2Z_SUPABASE_URL", "")).strip()
    if not resolved_url:
        client_cfg = load_client_config(root)
        if client_cfg:
            resolved_url = client_cfg.url
    resolved_key = (
        service_key
        or os.environ.get("A2Z_SUPABASE_SERVICE_ROLE_KEY", "")
        or env_vals.get("A2Z_SUPABASE_SERVICE_ROLE_KEY", "")
    ).strip()

    if not resolved_url or not resolved_key:
        raise AuthConfigError(
            "Admin credentials missing. Configure A2Z_SUPABASE_URL and A2Z_SUPABASE_SERVICE_ROLE_KEY in .env.admin."
        )
    return SupabaseAdminConfig(url=normalize_supabase_url(resolved_url), service_role_key=resolved_key)


def _windows_machine_guid() -> str:
    try:
        import winreg  # type: ignore[import-not-found]
        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Microsoft\Cryptography",
            0,
            winreg.KEY_READ | getattr(winreg, "KEY_WOW64_64KEY", 0),
        ) as key:
            value, _ = winreg.QueryValueEx(key, "MachineGuid")
            return str(value).strip()
    except Exception:
        return ""


def _darwin_platform_uuid() -> str:
    try:
        res = subprocess.run(
            ["ioreg", "-rd1", "-c", "IOPlatformExpertDevice"],
            capture_output=True, text=True, errors="replace", timeout=3,
        )
        match = re.search(r'"IOPlatformUUID"\s*=\s*"([^"]+)"', res.stdout)
        return match.group(1).strip() if match else ""
    except Exception:
        return ""


def _linux_machine_id() -> str:
    for candidate in (Path("/etc/machine-id"), Path("/var/lib/dbus/machine-id")):
        try:
            if candidate.is_file():
                value = candidate.read_text(encoding="utf-8", errors="replace").strip()
                if value:
                    return value
        except OSError:
            continue
    return ""


def compute_hwid(*, raw_override: str | None = None) -> str:
    """Return a deterministic one-way 64-hex SHA-256 hardware fingerprint for this PC."""
    if raw_override is not None:
        material = raw_override.strip()
    elif sys.platform == "win32":
        guid = _windows_machine_guid()
        material = f"win32|{guid}|{platform.machine()}" if guid else f"win32-fallback|{platform.node()}|{platform.machine()}"
    elif sys.platform == "darwin":
        uuid_val = _darwin_platform_uuid()
        material = f"darwin|{uuid_val}|{platform.machine()}" if uuid_val else f"darwin-fallback|{platform.node()}|{platform.machine()}"
    else:
        mid = _linux_machine_id()
        material = f"linux|{mid}|{platform.machine()}" if mid else f"linux-fallback|{platform.node()}|{platform.machine()}"

    digest = hashlib.sha256(f"{HWID_SALT}:{material}".encode("utf-8")).hexdigest()
    return digest


def device_summary_label() -> str:
    """Return a non-sensitive OS/architecture label (never includes hostname or serials)."""
    system_name = {"win32": "Windows", "darwin": "macOS"}.get(sys.platform, "Linux")
    release = platform.release()
    arch = platform.machine() or "unknown"
    return f"{system_name} {release} · {arch}"[:64]


def _supabase_rpc(url: str, api_key: str, fn_name: str, payload: dict, *, timeout: float = 10.0) -> dict:
    endpoint = f"{url}/rest/v1/rpc/{fn_name}"
    body = json.dumps(payload).encode("utf-8")
    req = Request(
        endpoint,
        data=body,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json",
            "apikey": api_key,
            "Authorization": f"Bearer {api_key}",
            "User-Agent": "A2Z-Ai-Toolkit",
        },
    )
    try:
        with urlopen(req, timeout=timeout) as resp:
            raw = resp.read(1_000_000).decode("utf-8", errors="replace")
    except HTTPError as exc:
        detail = ""
        try:
            err_json = json.loads(exc.read(65_536).decode("utf-8", errors="replace"))
            if isinstance(err_json, dict):
                detail = str(err_json.get("message") or err_json.get("error_description") or "")
        except Exception:
            detail = ""
        if exc.code in (401, 403):
            raise RuntimeError("Supabase rejected the API key or RPC permissions. Verify setup.sql and keys.") from None
        if exc.code == 404:
            raise RuntimeError(f"Supabase RPC '{fn_name}' not found. Run supabase/setup.sql in Supabase SQL Editor.") from None
        safe_msg = detail if detail and "@" not in detail else f"HTTP {exc.code}"
        raise RuntimeError(f"Authentication service error ({safe_msg}).") from None
    except URLError:
        raise RuntimeError("Cannot reach the authentication server. Check your internet connection.") from None
    except TimeoutError:
        raise RuntimeError("Authentication server timed out. Try again.") from None

    try:
        parsed = json.loads(raw) if raw.strip() else {}
    except ValueError:
        raise RuntimeError("Invalid response from authentication server.") from None
    if not isinstance(parsed, dict):
        raise RuntimeError("Unexpected response structure from authentication server.")
    return parsed


def login_with_hwid(
    config: SupabaseClientConfig,
    username: str,
    password: str,
    *,
    hwid: str | None = None,
    device_label: str | None = None,
) -> AuthResult:
    """Authenticate username + password and enforce 1-User-1-PC HWID binding."""
    clean_user = username.strip()
    if not USERNAME_RE.fullmatch(clean_user) or not password:
        return AuthResult(False, "invalid_credentials", "Enter a valid username and password")

    resolved_hwid = (hwid or compute_hwid()).lower().strip()
    if not HWID_RE.fullmatch(resolved_hwid):
        return AuthResult(False, "invalid_hwid", "Could not compute a valid hardware fingerprint")

    try:
        data = _supabase_rpc(
            config.url,
            config.anon_key,
            "a2z_client_login",
            {
                "p_username": clean_user,
                "p_password": password,
                "p_hwid": resolved_hwid,
                "p_device_label": (device_label if device_label is not None else device_summary_label())[:64],
            },
        )
    except RuntimeError as exc:
        return AuthResult(False, "network_error", str(exc))

    if not data.get("ok"):
        code = str(data.get("code") or "auth_failed")
        msg = str(data.get("message") or "Sign-in was rejected")
        return AuthResult(False, code, msg)

    token = str(data.get("session_token") or "").strip()
    if len(token) < 32:
        return AuthResult(False, "server_error", "Authentication server did not issue a valid session token")

    session = AuthSession(
        username=str(data.get("username") or clean_user),
        session_token=token,
        hwid=resolved_hwid,
        expires_at=str(data["expires_at"]) if data.get("expires_at") else None,
        newly_bound=bool(data.get("newly_bound")),
        is_admin=bool(data.get("is_admin")),
    )
    return AuthResult(True, "ok", "Signed in", session=session)


def verify_active_session(config: SupabaseClientConfig, session: AuthSession) -> AuthResult:
    """Re-check account active status, expiry, HWID lock, and session token before actions."""
    try:
        data = _supabase_rpc(
            config.url,
            config.anon_key,
            "a2z_verify_session",
            {
                "p_username": session.username,
                "p_session_token": session.session_token,
                "p_hwid": session.hwid,
            },
        )
    except RuntimeError as exc:
        return AuthResult(False, "network_error", str(exc))

    if not data.get("ok"):
        return AuthResult(
            False,
            str(data.get("code") or "session_invalid"),
            str(data.get("message") or "Session expired. Sign in again."),
        )

    refreshed = AuthSession(
        username=str(data.get("username") or session.username),
        session_token=session.session_token,
        hwid=session.hwid,
        expires_at=str(data["expires_at"]) if data.get("expires_at") else None,
        newly_bound=False,
        is_admin=bool(data.get("is_admin", session.is_admin)),
    )
    return AuthResult(True, "ok", "Session active", session=refreshed)


def logout_session(config: SupabaseClientConfig, session: AuthSession) -> None:
    try:
        _supabase_rpc(
            config.url,
            config.anon_key,
            "a2z_client_logout",
            {"p_username": session.username, "p_session_token": session.session_token},
            timeout=5.0,
        )
    except RuntimeError:
        pass


def normalize_validation_date(value: str | None) -> str | None:
    """Parse YYYY-MM-DD (or ISO timestamp) into an end-of-day UTC ISO string, or None for Lifetime."""
    raw = (value or "").strip()
    if not raw or raw.lower() == "lifetime":
        return None
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", raw):
        try:
            dt = datetime.strptime(raw, "%Y-%m-%d").replace(hour=23, minute=59, second=59, tzinfo=timezone.utc)
        except ValueError as exc:
            raise ValueError("Enter a valid calendar date (YYYY-MM-DD).") from exc
        return dt.isoformat()
    try:
        parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError("Enter a valid validation date (YYYY-MM-DD) or choose Lifetime.") from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc).isoformat()


# --- In-App EXE Admin Panel Operations (verified via Admin Session Token, no service_role bundled) ---

def _require_local_admin(session: AuthSession) -> None:
    if not session.is_admin:
        raise PermissionError("Admin privileges are required.")


def panel_list_users(config: SupabaseClientConfig, session: AuthSession) -> list[dict]:
    _require_local_admin(session)
    data = _supabase_rpc(
        config.url,
        config.anon_key,
        "a2z_panel_list_users",
        {"p_admin_username": session.username, "p_admin_session_token": session.session_token},
    )
    if not data.get("ok"):
        raise RuntimeError(str(data.get("message") or "Could not load users."))
    rows = data.get("users", [])
    return rows if isinstance(rows, list) else []


def panel_create_user(
    config: SupabaseClientConfig,
    session: AuthSession,
    username: str,
    password: str,
    *,
    validation_date: str | None = None,
    notes: str = "",
    is_admin: bool = False,
) -> dict:
    _require_local_admin(session)
    expires_iso = normalize_validation_date(validation_date)
    data = _supabase_rpc(
        config.url,
        config.anon_key,
        "a2z_panel_create_user",
        {
            "p_admin_username": session.username,
            "p_admin_session_token": session.session_token,
            "p_username": username.strip(),
            "p_password": password,
            "p_expires_at": expires_iso,
            "p_notes": notes[:200],
            "p_is_admin": bool(is_admin),
        },
    )
    if not data.get("ok"):
        raise RuntimeError(str(data.get("message") or "Could not create user."))
    return data


def panel_set_active(config: SupabaseClientConfig, session: AuthSession, username: str, active: bool) -> dict:
    _require_local_admin(session)
    data = _supabase_rpc(
        config.url,
        config.anon_key,
        "a2z_panel_set_active",
        {
            "p_admin_username": session.username,
            "p_admin_session_token": session.session_token,
            "p_username": username.strip(),
            "p_active": bool(active),
        },
    )
    if not data.get("ok"):
        raise RuntimeError(str(data.get("message") or "Could not update user status."))
    return data


def panel_set_validation_date(
    config: SupabaseClientConfig,
    session: AuthSession,
    username: str,
    validation_date: str | None,
) -> dict:
    _require_local_admin(session)
    expires_iso = normalize_validation_date(validation_date)
    data = _supabase_rpc(
        config.url,
        config.anon_key,
        "a2z_panel_set_validation_date",
        {
            "p_admin_username": session.username,
            "p_admin_session_token": session.session_token,
            "p_username": username.strip(),
            "p_expires_at": expires_iso,
        },
    )
    if not data.get("ok"):
        raise RuntimeError(str(data.get("message") or "Could not update validation date."))
    return data


def panel_reset_hwid(config: SupabaseClientConfig, session: AuthSession, username: str) -> dict:
    _require_local_admin(session)
    data = _supabase_rpc(
        config.url,
        config.anon_key,
        "a2z_panel_reset_hwid",
        {
            "p_admin_username": session.username,
            "p_admin_session_token": session.session_token,
            "p_username": username.strip(),
        },
    )
    if not data.get("ok"):
        raise RuntimeError(str(data.get("message") or "Could not reset PC lock."))
    return data


def panel_set_password(config: SupabaseClientConfig, session: AuthSession, username: str, password: str) -> dict:
    _require_local_admin(session)
    data = _supabase_rpc(
        config.url,
        config.anon_key,
        "a2z_panel_set_password",
        {
            "p_admin_username": session.username,
            "p_admin_session_token": session.session_token,
            "p_username": username.strip(),
            "p_password": password,
        },
    )
    if not data.get("ok"):
        raise RuntimeError(str(data.get("message") or "Could not update password."))
    return data


def panel_delete_user(config: SupabaseClientConfig, session: AuthSession, username: str) -> dict:
    _require_local_admin(session)
    data = _supabase_rpc(
        config.url,
        config.anon_key,
        "a2z_panel_delete_user",
        {
            "p_admin_username": session.username,
            "p_admin_session_token": session.session_token,
            "p_username": username.strip(),
        },
    )
    if not data.get("ok"):
        raise RuntimeError(str(data.get("message") or "Could not delete user."))
    return data


# --- Admin Operations (require SUPABASE_SERVICE_ROLE_KEY) ---

def admin_list_users(admin_cfg: SupabaseAdminConfig) -> list[dict]:
    data = _supabase_rpc(admin_cfg.url, admin_cfg.service_role_key, "a2z_admin_list_users", {})
    if not data.get("ok"):
        raise RuntimeError(str(data.get("message") or "Could not list users."))
    users = data.get("users", [])
    return users if isinstance(users, list) else []


def admin_create_user(
    admin_cfg: SupabaseAdminConfig,
    username: str,
    password: str,
    *,
    days: int | None = None,
    notes: str = "",
    is_admin: bool = False,
) -> dict:
    payload: dict = {
        "p_username": username.strip(),
        "p_password": password,
        "p_days": days if (days is not None and days > 0) else None,
        "p_notes": notes[:200],
    }
    if is_admin:
        payload["p_is_admin"] = True
    data = _supabase_rpc(
        admin_cfg.url,
        admin_cfg.service_role_key,
        "a2z_admin_create_user",
        payload,
    )
    if not data.get("ok"):
        raise RuntimeError(str(data.get("message") or "Could not create user."))
    return data


def admin_reset_hwid(admin_cfg: SupabaseAdminConfig, username: str) -> dict:
    data = _supabase_rpc(
        admin_cfg.url,
        admin_cfg.service_role_key,
        "a2z_admin_reset_hwid",
        {"p_username": username.strip()},
    )
    if not data.get("ok"):
        raise RuntimeError(str(data.get("message") or "Could not reset HWID."))
    return data


def admin_set_active(admin_cfg: SupabaseAdminConfig, username: str, active: bool) -> dict:
    data = _supabase_rpc(
        admin_cfg.url,
        admin_cfg.service_role_key,
        "a2z_admin_set_active",
        {"p_username": username.strip(), "p_active": bool(active)},
    )
    if not data.get("ok"):
        raise RuntimeError(str(data.get("message") or "Could not update account status."))
    return data


def admin_set_expiry(admin_cfg: SupabaseAdminConfig, username: str, days: int | None) -> dict:
    data = _supabase_rpc(
        admin_cfg.url,
        admin_cfg.service_role_key,
        "a2z_admin_set_expiry",
        {"p_username": username.strip(), "p_days": days if (days is not None and days > 0) else None},
    )
    if not data.get("ok"):
        raise RuntimeError(str(data.get("message") or "Could not update expiration."))
    return data


def admin_set_password(admin_cfg: SupabaseAdminConfig, username: str, password: str) -> dict:
    data = _supabase_rpc(
        admin_cfg.url,
        admin_cfg.service_role_key,
        "a2z_admin_set_password",
        {"p_username": username.strip(), "p_password": password},
    )
    if not data.get("ok"):
        raise RuntimeError(str(data.get("message") or "Could not update password."))
    return data


def admin_delete_user(admin_cfg: SupabaseAdminConfig, username: str) -> dict:
    data = _supabase_rpc(
        admin_cfg.url,
        admin_cfg.service_role_key,
        "a2z_admin_delete_user",
        {"p_username": username.strip()},
    )
    if not data.get("ok"):
        raise RuntimeError(str(data.get("message") or "Could not delete user."))
    return data
