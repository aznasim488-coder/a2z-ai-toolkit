#!/usr/bin/env python3
"""Administrator CLI and local Desktop Console for A2Z Ai Toolkit user & HWID management.

Uses SUPABASE_SERVICE_ROLE_KEY from .env.admin, environment variables, or in-memory
session login. Never bundle this script or .env.admin into client distributions.
"""
from __future__ import annotations

import argparse
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import webbrowser

from auth_service import (
    AuthConfigError,
    SupabaseAdminConfig,
    admin_create_user,
    admin_delete_user,
    admin_list_users,
    admin_reset_hwid,
    admin_set_active,
    admin_set_expiry,
    admin_set_password,
    load_admin_config,
    normalize_supabase_url,
)


def open_app_window(url: str, title: str = "A2Z Ai Toolkit") -> subprocess.Popen | None:
    """Open URL in a chromeless Edge/Chrome desktop app window when available."""
    candidates: list[str] = []
    if sys.platform == "win32":
        for root_var in ("ProgramFiles(x86)", "ProgramFiles", "LOCALAPPDATA"):
            base = os.environ.get(root_var, "")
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
        for binary in ("google-chrome", "chromium", "chromium-browser", "microsoft-edge"):
            found = shutil.which(binary)
            if found:
                candidates.append(found)

    profile_root = Path(os.environ.get("LOCALAPPDATA") or Path.home()) / "A2Z-Ai-Toolkit" / "admin-window"
    try:
        profile_root.mkdir(parents=True, exist_ok=True)
    except OSError:
        profile_root = None

    for exe in candidates:
        if Path(exe).is_file():
            cmd = [exe, f"--app={url}", "--window-size=1180,780", "--no-first-run", "--no-default-browser-check"]
            if profile_root is not None:
                cmd.append(f"--user-data-dir={profile_root}")
            try:
                return subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            except OSError:
                continue

    webbrowser.open(url)
    return None


ADMIN_HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>A2Z Ai Toolkit · Operator Administration</title>
<style>
  :root {
    --bg: #0d0f12;
    --surface: #14171c;
    --surface-2: #1b1f26;
    --surface-3: #232831;
    --border: rgba(235, 240, 246, 0.08);
    --border-strong: rgba(235, 240, 246, 0.16);
    --text: #eef2f6;
    --text-2: #9aa5b4;
    --muted: #636e7e;
    --accent: #38bdf8;
    --ok: #34d399;
    --warn: #f59e0b;
    --danger: #f87171;
    --mono: "Cascadia Mono", "JetBrains Mono", Consolas, monospace;
    --sans: "Segoe UI Variable Text", "Segoe UI", -apple-system, BlinkMacSystemFont, sans-serif;
  }
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body {
    background: var(--bg);
    color: var(--text);
    font-family: var(--sans);
    font-size: 14px;
    line-height: 1.5;
    min-height: 100vh;
    -webkit-font-smoothing: antialiased;
  }
  .topbar {
    height: 56px;
    padding: 0 28px;
    border-bottom: 1px solid var(--border);
    background: var(--surface);
    display: flex;
    align-items: center;
    justify-content: space-between;
  }
  .brand { display: flex; align-items: center; gap: 12px; }
  .dot { width: 8px; height: 8px; border-radius: 4px; background: var(--ok); }
  .dot.disconnected { background: var(--warn); }
  .brand-title { font-size: 15px; font-weight: 600; letter-spacing: -0.01em; }
  .brand-sub { color: var(--muted); font-size: 13px; }
  .shell { max-width: 1280px; margin: 0 auto; padding: 28px; display: grid; gap: 24px; }
  .stats { display: grid; grid-template-columns: repeat(4, 1fr); gap: 16px; }
  .card {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 20px;
  }
  .stat-label { color: var(--text-2); font-size: 13px; margin-bottom: 8px; }
  .stat-val { font-size: 28px; font-weight: 600; font-variant-numeric: tabular-nums; }
  .grid-main { display: grid; grid-template-columns: 320px 1fr; gap: 20px; align-items: start; }
  h2 { font-size: 15px; font-weight: 600; margin-bottom: 16px; }
  .field { display: grid; gap: 6px; margin-bottom: 14px; }
  label { color: var(--text-2); font-size: 13px; }
  input, select {
    height: 36px;
    padding: 0 12px;
    border-radius: 8px;
    border: 1px solid var(--border-strong);
    background: var(--surface-2);
    color: var(--text);
    font-family: inherit;
    font-size: 13px;
    outline: none;
    transition: border-color 140ms ease;
  }
  input:focus, select:focus { border-color: var(--accent); }
  .btn {
    height: 36px;
    padding: 0 14px;
    border-radius: 8px;
    border: 1px solid var(--border-strong);
    background: var(--surface-2);
    color: var(--text);
    font-family: inherit;
    font-size: 13px;
    font-weight: 500;
    cursor: pointer;
    transition: background-color 140ms ease, border-color 140ms ease;
  }
  .btn:hover { background: var(--surface-3); }
  .btn-primary {
    background: #eef2f6;
    color: #0d0f12;
    border-color: #eef2f6;
    width: 100%;
  }
  .btn-primary:hover { background: #ffffff; }
  .btn-sm { height: 28px; padding: 0 10px; font-size: 12px; border-radius: 6px; }
  .btn-danger { color: var(--danger); border-color: rgba(248, 113, 113, 0.25); }
  .btn-danger:hover { background: rgba(248, 113, 113, 0.12); }
  table { width: 100%; border-collapse: collapse; }
  th {
    text-align: left;
    font-weight: 500;
    color: var(--muted);
    font-size: 12px;
    padding: 0 12px 12px 12px;
    border-bottom: 1px solid var(--border);
  }
  td {
    padding: 12px;
    border-bottom: 1px solid var(--border);
    vertical-align: middle;
    font-size: 13px;
  }
  tr:last-child td { border-bottom: none; }
  .mono { font-family: var(--mono); font-size: 12px; font-variant-numeric: tabular-nums; }
  .status-pill {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-size: 12px;
    color: var(--text-2);
  }
  .s-dot { width: 6px; height: 6px; border-radius: 3px; }
  .actions-cell { display: flex; gap: 6px; flex-wrap: wrap; justify-content: flex-end; }
  .notice {
    padding: 12px 16px;
    border-radius: 8px;
    border: 1px solid var(--border-strong);
    background: var(--surface-2);
    font-size: 13px;
    color: var(--text-2);
    display: none;
  }
  .notice.show { display: block; }
  .notice.error { border-color: rgba(248, 113, 113, 0.35); color: #fca5a5; }
  #connect_card { max-width: 520px; margin: 64px auto; }
  @media (max-width: 920px) {
    .stats { grid-template-columns: repeat(2, 1fr); }
    .grid-main { grid-template-columns: 1fr; }
  }
</style>
</head>
<body>
  <header class="topbar">
    <div class="brand">
      <span id="conn_dot" class="dot disconnected"></span>
      <span class="brand-title">A2Z Ai Toolkit</span>
      <span class="brand-sub">Operator Access &amp; 1-PC Lock Administration</span>
    </div>
    <div style="display:flex;gap:8px;align-items:center;">
      <span id="host_label" class="mono" style="color:var(--muted)"></span>
      <button id="refresh_btn" class="btn btn-sm" onclick="loadUsers()" style="display:none">Refresh</button>
    </div>
  </header>

  <main class="shell">
    <div id="notice" class="notice"></div>

    <section id="connect_card" class="card" style="display:none">
      <h2>Connect Supabase Admin Key</h2>
      <p style="color:var(--text-2);font-size:13px;margin-bottom:16px">
        Enter your Supabase Project URL and <code>service_role</code> key for this admin session, or save them locally in git-ignored <code>.env.admin</code>.
      </p>
      <div class="field">
        <label for="sb_url">Supabase project URL</label>
        <input id="sb_url" type="url" placeholder="https://your-project.supabase.co">
      </div>
      <div class="field">
        <label for="sb_key">Service role secret key</label>
        <input id="sb_key" type="password" placeholder="eyJ... or sb_secret_...">
      </div>
      <button class="btn btn-primary" onclick="connectAdmin()">Connect session</button>
    </section>

    <div id="admin_body" style="display:none;gap:24px">
      <section class="stats">
        <div class="card"><div class="stat-label">Total accounts</div><div id="st_total" class="stat-val">0</div></div>
        <div class="card"><div class="stat-label">Active access</div><div id="st_active" class="stat-val">0</div></div>
        <div class="card"><div class="stat-label">Bound to 1 PC</div><div id="st_bound" class="stat-val">0</div></div>
        <div class="card"><div class="stat-label">Blocked or expired</div><div id="st_inactive" class="stat-val">0</div></div>
      </section>

      <section class="grid-main">
        <div class="card">
          <h2>Create operator account</h2>
          <div class="field">
            <label for="new_user">Username</label>
            <input id="new_user" type="text" placeholder="operator_01" autocomplete="off">
          </div>
          <div class="field">
            <label for="new_pass">Password (min 6 chars)</label>
            <input id="new_pass" type="text" placeholder="Strong password" autocomplete="off">
          </div>
          <div class="field">
            <label for="new_days">Access duration</label>
            <select id="new_days">
              <option value="0">Lifetime access</option>
              <option value="7">7 days</option>
              <option value="30" selected>30 days</option>
              <option value="90">90 days</option>
              <option value="365">365 days</option>
            </select>
          </div>
          <div class="field">
            <label for="new_notes">Note (optional)</label>
            <input id="new_notes" type="text" placeholder="Customer reference">
          </div>
          <button class="btn btn-primary" onclick="createUser()">Create account</button>
        </div>

        <div class="card" style="overflow-x:auto">
          <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:16px">
            <h2 style="margin:0">Registered accounts &amp; PC locks</h2>
            <span id="row_count" class="mono" style="color:var(--muted)">0 accounts</span>
          </div>
          <table>
            <thead>
              <tr>
                <th>Username</th>
                <th>Status</th>
                <th>Bound PC (HWID)</th>
                <th>Expires</th>
                <th style="text-align:right">Controls</th>
              </tr>
            </thead>
            <tbody id="users_tbody"></tbody>
          </table>
        </div>
      </section>
    </div>
  </main>

<script>
const TOKEN = "__CSRF_TOKEN__";

function showNotice(msg, isError = false) {
  const el = document.getElementById("notice");
  el.textContent = msg;
  el.className = isError ? "notice show error" : "notice show";
}

async function api(path, body = {}) {
  const res = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-A2Z-Token": TOKEN },
    body: JSON.stringify(body)
  });
  return res.json();
}

function esc(s) {
  const d = document.createElement("div");
  d.textContent = s == null ? "" : String(s);
  return d.innerHTML;
}

function fmtDate(iso) {
  if (!iso) return "Lifetime";
  const d = new Date(iso);
  if (isNaN(d.getTime())) return iso;
  return d.toISOString().slice(0, 10);
}

async function connectAdmin() {
  const url = document.getElementById("sb_url").value.trim();
  const key = document.getElementById("sb_key").value.trim();
  const res = await api("/api/connect", { url, key });
  if (!res.ok) { showNotice(res.message || "Could not connect", true); return; }
  showNotice("Connected to Supabase admin RPC");
  await loadUsers();
}

async function loadUsers() {
  const res = await api("/api/list");
  if (res.need_config) {
    document.getElementById("connect_card").style.display = "block";
    document.getElementById("admin_body").style.display = "none";
    document.getElementById("conn_dot").className = "dot disconnected";
    return;
  }
  if (!res.ok) { showNotice(res.message || "Failed to load users", true); return; }

  document.getElementById("connect_card").style.display = "none";
  document.getElementById("admin_body").style.display = "grid";
  document.getElementById("refresh_btn").style.display = "inline-block";
  document.getElementById("conn_dot").className = "dot";
  document.getElementById("host_label").textContent = res.host || "";

  const users = res.users || [];
  document.getElementById("row_count").textContent = users.length + (users.length === 1 ? " account" : " accounts");
  document.getElementById("st_total").textContent = users.length;
  document.getElementById("st_active").textContent = users.filter(u => u.is_active && !u.expired).length;
  document.getElementById("st_bound").textContent = users.filter(u => u.hwid_bound).length;
  document.getElementById("st_inactive").textContent = users.filter(u => !u.is_active || u.expired).length;

  const tbody = document.getElementById("users_tbody");
  if (!users.length) {
    tbody.innerHTML = '<tr><td colspan="5" style="color:var(--muted);padding:24px 12px">No accounts created yet</td></tr>';
    return;
  }
  tbody.innerHTML = users.map(u => {
    const stateColor = !u.is_active ? "var(--danger)" : (u.expired ? "var(--warn)" : "var(--ok)");
    const stateText = !u.is_active ? "Blocked" : (u.expired ? "Expired" : "Active");
    const hwidCell = u.hwid_bound
      ? `<span class="mono">${esc(u.hwid_prefix)}…</span><div style="color:var(--muted);font-size:11px">${esc(u.bound_device_label || "Locked PC")}</div>`
      : `<span style="color:var(--muted)">Unbound (next PC locks)</span>`;
    return `<tr>
      <td>
        <div style="font-weight:500">${esc(u.username)}</div>
        ${u.notes ? `<div style="color:var(--muted);font-size:12px">${esc(u.notes)}</div>` : ""}
      </td>
      <td><span class="status-pill"><span class="s-dot" style="background:${stateColor}"></span>${stateText}</span></td>
      <td>${hwidCell}</td>
      <td class="mono">${esc(fmtDate(u.expires_at))}</td>
      <td>
        <div class="actions-cell">
          <button class="btn btn-sm" data-u="${esc(u.username)}" onclick="resetHwid(this.dataset.u)" ${u.hwid_bound ? "" : "disabled"}>Reset PC</button>
          <button class="btn btn-sm" data-u="${esc(u.username)}" onclick="toggleActive(this.dataset.u, ${!u.is_active})">${u.is_active ? "Block" : "Unblock"}</button>
          <button class="btn btn-sm" data-u="${esc(u.username)}" onclick="extendUser(this.dataset.u)">Expiry</button>
          <button class="btn btn-sm btn-danger" data-u="${esc(u.username)}" onclick="removeUser(this.dataset.u)">Delete</button>
        </div>
      </td>
    </tr>`;
  }).join("");
}

async function createUser() {
  const username = document.getElementById("new_user").value.trim();
  const password = document.getElementById("new_pass").value;
  const days = parseInt(document.getElementById("new_days").value, 10);
  const notes = document.getElementById("new_notes").value.trim();
  const res = await api("/api/create", { username, password, days, notes });
  if (!res.ok) { showNotice(res.message, true); return; }
  document.getElementById("new_user").value = "";
  document.getElementById("new_pass").value = "";
  document.getElementById("new_notes").value = "";
  showNotice("Created account " + username);
  await loadUsers();
}

async function resetHwid(username) {
  const res = await api("/api/reset_hwid", { username });
  if (!res.ok) { showNotice(res.message, true); return; }
  showNotice("Reset PC lock for " + username + " — their next login will bind the new PC");
  await loadUsers();
}

async function toggleActive(username, active) {
  const res = await api("/api/set_active", { username, active });
  if (!res.ok) { showNotice(res.message, true); return; }
  showNotice((active ? "Unblocked " : "Blocked ") + username);
  await loadUsers();
}

async function extendUser(username) {
  const raw = prompt("Enter days from today (e.g. 7, 30, 90) or 0 for Lifetime:", "30");
  if (raw === null) return;
  const days = parseInt(raw, 10);
  if (isNaN(days) || days < 0) { showNotice("Enter a non-negative integer", true); return; }
  const res = await api("/api/set_expiry", { username, days });
  if (!res.ok) { showNotice(res.message, true); return; }
  showNotice("Updated expiration for " + username);
  await loadUsers();
}

async function removeUser(username) {
  if (!confirm("Permanently delete account '" + username + "'?")) return;
  const res = await api("/api/delete", { username });
  if (!res.ok) { showNotice(res.message, true); return; }
  showNotice("Deleted account " + username);
  await loadUsers();
}

loadUsers();
</script>
</body>
</html>
"""


class _AdminState:
    def __init__(self, repo: Path) -> None:
        self.repo = repo
        self.token = secrets.token_urlsafe(24)
        self.config: SupabaseAdminConfig | None = None
        try:
            self.config = load_admin_config(repo)
        except AuthConfigError:
            self.config = None


def run_admin_gui(repo: Path) -> int:
    state = _AdminState(repo)

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args) -> None:
            return

        def _send_json(self, payload: dict, status: int = 200) -> None:
            raw = json.dumps(payload).encode("utf-8")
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
            page = ADMIN_HTML.replace("__CSRF_TOKEN__", state.token).encode("utf-8")
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(page)))
            self.end_headers()
            self.wfile.write(page)

        def do_POST(self) -> None:
            if self.headers.get("X-A2Z-Token") != state.token:
                self._send_json({"ok": False, "message": "Invalid local session token."}, 403)
                return
            length = min(int(self.headers.get("Content-Length", "0") or 0), 65_536)
            try:
                body = json.loads(self.rfile.read(length).decode("utf-8")) if length else {}
            except ValueError:
                self._send_json({"ok": False, "message": "Invalid JSON body."}, 400)
                return

            try:
                if self.path == "/api/connect":
                    url = normalize_supabase_url(str(body.get("url", "")))
                    key = str(body.get("key", "")).strip()
                    if not key:
                        raise RuntimeError("Service role key is required.")
                    candidate = SupabaseAdminConfig(url=url, service_role_key=key)
                    admin_list_users(candidate)
                    state.config = candidate
                    self._send_json({"ok": True})
                    return

                if state.config is None:
                    self._send_json({"ok": False, "need_config": True})
                    return

                if self.path == "/api/list":
                    users = admin_list_users(state.config)
                    host = state.config.url.removeprefix("https://")
                    self._send_json({"ok": True, "users": users, "host": host})
                elif self.path == "/api/create":
                    days_val = int(body.get("days", 0) or 0)
                    admin_create_user(
                        state.config,
                        str(body.get("username", "")),
                        str(body.get("password", "")),
                        days=days_val if days_val > 0 else None,
                        notes=str(body.get("notes", "")),
                    )
                    self._send_json({"ok": True})
                elif self.path == "/api/reset_hwid":
                    admin_reset_hwid(state.config, str(body.get("username", "")))
                    self._send_json({"ok": True})
                elif self.path == "/api/set_active":
                    admin_set_active(state.config, str(body.get("username", "")), bool(body.get("active")))
                    self._send_json({"ok": True})
                elif self.path == "/api/set_expiry":
                    days_val = int(body.get("days", 0) or 0)
                    admin_set_expiry(state.config, str(body.get("username", "")), days_val if days_val > 0 else None)
                    self._send_json({"ok": True})
                elif self.path == "/api/delete":
                    admin_delete_user(state.config, str(body.get("username", "")))
                    self._send_json({"ok": True})
                else:
                    self._send_json({"ok": False, "message": "Unknown endpoint."}, 404)
            except (AuthConfigError, RuntimeError, ValueError) as exc:
                self._send_json({"ok": False, "message": str(exc)})

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    url = f"http://127.0.0.1:{port}/"
    print(f"A2Z Ai Toolkit Admin Console running on {url} (Press Ctrl+C to stop)")
    open_app_window(url, "A2Z Ai Toolkit · Admin")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="A2Z Ai Toolkit user & 1-PC HWID administrator")
    parser.add_argument("--gui", action="store_true", help="Open local Desktop Admin Console")
    parser.add_argument("--list", action="store_true", help="List registered user accounts")
    parser.add_argument("--create", metavar="USERNAME", help="Create a new user account")
    parser.add_argument("--password", metavar="PASSWORD", help="Password for --create or --set-password")
    parser.add_argument("--days", type=int, default=0, help="Access days (0 = lifetime)")
    parser.add_argument("--notes", default="", help="Optional account note")
    parser.add_argument("--admin", action="store_true", help="Grant multi-PC Admin Panel privileges to --create user")
    parser.add_argument("--reset-hwid", metavar="USERNAME", help="Unbind user's locked PC so they can move devices")
    parser.add_argument("--block", metavar="USERNAME", help="Disable an account immediately")
    parser.add_argument("--unblock", metavar="USERNAME", help="Re-enable a blocked account")
    parser.add_argument("--set-expiry", metavar="USERNAME", help="Update account expiration (--days N or 0 for lifetime)")
    parser.add_argument("--set-password", metavar="USERNAME", help="Reset a user's password (requires --password)")
    parser.add_argument("--delete", metavar="USERNAME", help="Permanently delete a user account")
    args = parser.parse_args(argv)

    repo = Path(__file__).resolve().parent
    has_cli_action = any([
        args.list, args.create, args.reset_hwid, args.block,
        args.unblock, args.set_expiry, args.set_password, args.delete,
    ])
    if args.gui or not has_cli_action:
        return run_admin_gui(repo)

    try:
        cfg = load_admin_config(repo)
        if args.create:
            if not args.password:
                parser.error("--create requires --password")
            res = admin_create_user(
                cfg,
                args.create,
                args.password,
                days=args.days or None,
                notes=args.notes,
                is_admin=bool(args.admin),
            )
            exp = res.get("expires_at") or "Lifetime"
            role = " [ADMIN · Any PC]" if res.get("is_admin") else ""
            print(f"Created user '{res['username']}'{role} (expires: {exp})")
        if args.reset_hwid:
            res = admin_reset_hwid(cfg, args.reset_hwid)
            print(f"Reset PC HWID lock for '{res['username']}'")
        if args.block:
            res = admin_set_active(cfg, args.block, False)
            print(f"Blocked '{res['username']}'")
        if args.unblock:
            res = admin_set_active(cfg, args.unblock, True)
            print(f"Unblocked '{res['username']}'")
        if args.set_expiry:
            res = admin_set_expiry(cfg, args.set_expiry, args.days or None)
            print(f"Updated expiry for '{res['username']}' -> {res.get('expires_at') or 'Lifetime'}")
        if args.set_password:
            if not args.password:
                parser.error("--set-password requires --password")
            res = admin_set_password(cfg, args.set_password, args.password)
            print(f"Updated password for '{res['username']}'")
        if args.delete:
            res = admin_delete_user(cfg, args.delete)
            print(f"Deleted user '{res['username']}'")
        if args.list:
            rows = admin_list_users(cfg)
            print(f"{'USERNAME':<20} {'STATUS':<10} {'PC LOCK':<16} {'EXPIRES':<12} {'DEVICE'}")
            print("-" * 76)
            for row in rows:
                status = "Blocked" if not row.get("is_active") else ("Expired" if row.get("expired") else "Active")
                if row.get("is_admin"):
                    hwid_txt = "Any PC (Admin)"
                else:
                    hwid_txt = f"{row['hwid_prefix']}..." if row.get("hwid_bound") else "Unbound"
                exp_txt = str(row.get("expires_at") or "Lifetime")[:10]
                dev_txt = str(row.get("bound_device_label") or "")
                print(f"{row.get('username', ''):<20} {status:<10} {hwid_txt:<16} {exp_txt:<12} {dev_txt}")
    except (AuthConfigError, RuntimeError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
