# Desktop GUI, 1-User-1-PC Login & Windows `.exe` Packaging

[Documentation home](README.md) · [Project overview](../README.md) · [Security precautions](../SECURITY.md)

A2Z Ai Toolkit includes a **Hardware-Bound Desktop GUI** (`desktop_ui.py` / `run-desktop.ps1`), a **Supabase 1-User-1-PC (HWID) authentication system** (`auth_service.py` + [setup.sql](../supabase/setup.sql)), an **Operator Admin Console** (`admin_users.py`), and a **Windows `.exe` packager** ([build-exe.ps1](../tools/windows/build-exe.ps1)).

> [!CAUTION]
> Every Google Play billing safety rule still applies: **Check Device & Offers** is read-only, while **Pro** and **Ultra** checkout steps require separate explicit confirmation and can initiate real Google Play charges. Never commit `.env.admin`, `config.local.json`, passwords, or `service_role` keys to Git.

---

## 1. Set up Supabase (free hosted 1-User-1-PC backend)

1. Create a free project at https://supabase.com.
2. In your Supabase Dashboard, open **SQL Editor → New query**, paste the entire contents of [`supabase/setup.sql`](../supabase/setup.sql), and click **Run** (re-run whenever `supabase/setup.sql` is updated; it upgrades existing tables safely).
   - This creates `public.a2z_users` with **strict Row-Level Security (RLS)** so nobody with the public `anon` key can read or modify the table directly.
   - Passwords are stored hashed with **bcrypt** (`pgcrypto`).
   - Standard user logins go through `a2z_client_login` and `a2z_verify_session`, enforcing **1 account = 1 SHA-256 PC Hardware ID (HWID)** and account validation dates.
   - **Admin accounts (`is_admin = true`, automatically enabled on username `admin`)** can sign in from **any PC** without HWID lock and gain access to the built-in **Admin panel** inside `A2Z-Ai-Toolkit.exe` (powered by session-verified `a2z_panel_*` RPCs so `service_role` is never bundled into the `.exe`).
3. In Supabase Dashboard, go to **Project Settings → API** and copy:
   - **Project URL** (`https://<your-project-id>.supabase.co`)
   - **`anon` `public` key** (safe for client builds)
   - **`service_role` `secret` key** (**admin-only** — keep strictly private on your own PC!)

---

## 2. Configure your local PC

### Client config (`config.local.json` — git-ignored, bundled into client `.exe`)

Create `config.local.json` in the project root:

```json
{
  "supabase_url": "https://YOUR_PROJECT_ID.supabase.co",
  "supabase_anon_key": "YOUR_SUPABASE_ANON_PUBLIC_KEY"
}
```

### Admin config (`.env.admin` — git-ignored, NEVER bundled into client `.exe`)

Create `.env.admin` on **your admin PC only** (git-ignored, never committed):

```ini
A2Z_SUPABASE_URL=https://YOUR_PROJECT_ID.supabase.co
A2Z_SUPABASE_SERVICE_ROLE_KEY=YOUR_SUPABASE_SERVICE_ROLE_SECRET_KEY
```

---

## 3. Built-in EXE Admin Panel & CLI User Management

When signed into `A2Z-Ai-Toolkit.exe` with an **Admin** account (`is_admin = true`):
- An **Admin panel** tab appears in the left sidebar (completely hidden and server-rejected for regular users).
- **Multi-PC login**: Admin accounts can log in from any PC without triggering a 1-PC HWID lock.
- **Create users**: Set username, password, optional note, and an exact **validation date** (`YYYY-MM-DD`) or **Lifetime**.
- **Update validation dates**: Set or change an already-set validation date anytime from the **Manage users** table (`Set date` / `Change date`).
- **Ban / Unban & Reset PC**: Ban or unban accounts (immediately revoking active sessions), reset 1-PC HWID locks, change passwords, or delete accounts.

You can also open the standalone **Desktop Admin Console** on your admin PC:

```powershell
python admin_users.py --gui
```

Or manage accounts from PowerShell CLI:

```powershell
# Create a 30-day user (first PC they sign in from locks automatically)
python admin_users.py --create operator01 --password "StrongPassword123" --days 30

# Create a lifetime user (--days 0)
python admin_users.py --create vip_user --password "StrongPassword456" --days 0

# List all accounts, bound PC status, and expiration dates
python admin_users.py --list

# Reset a user's PC lock so they can sign in on a new computer
python admin_users.py --reset-hwid operator01

# Block / unblock / update expiration / delete
python admin_users.py --block operator01
python admin_users.py --unblock operator01
python admin_users.py --set-expiry operator01 --days 7
python admin_users.py --delete operator01
```

---

## 4. Launch the Stylish Desktop GUI

From PowerShell:

```powershell
powershell -ExecutionPolicy Bypass -File .\run-desktop.ps1
```

*(You can also run `.\run-all.ps1 -Desktop`. When `config.local.json` is present, the classic Textual terminal UI `.\run-all.ps1` also prompts for operator login.)*

---

## 5. Package a standalone Windows `.exe` for end users

To prevent end users from editing Python source files, make your source repository **private** (or keep commercial distribution separate) and build the compiled Windows bundle:

```powershell
powershell -ExecutionPolicy Bypass -File .\tools\windows\build-exe.ps1
```

- Output folder: `dist\A2Z-Ai-Toolkit\A2Z-Ai-Toolkit.exe` (zip the `dist\A2Z-Ai-Toolkit` folder to distribute to users; users still install MuMuPlayer separately).
- The build script automatically verifies that `config.local.json` does **not** contain a `service_role` secret key and ensures `.env.admin`, `admin_users.py`, `accounts.txt`, and `logs/` are excluded.
