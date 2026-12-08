"""Offline regression tests for 1-User-1-PC HWID auth, Admin controls, and Desktop GUI."""
from __future__ import annotations

import base64
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import auth_service
from auth_service import (
    AuthConfigError,
    SupabaseAdminConfig,
    SupabaseClientConfig,
    admin_create_user,
    admin_delete_user,
    admin_list_users,
    admin_reset_hwid,
    admin_set_active,
    admin_set_expiry,
    compute_hwid,
    load_client_config,
    login_with_hwid,
    normalize_validation_date,
    verify_active_session,
)
from desktop_ui import DesktopController, open_system_browser


def _fake_jwt(role: str) -> str:
    header = base64.urlsafe_b64encode(b'{"alg":"HS256","typ":"JWT"}').decode("ascii").rstrip("=")
    payload = base64.urlsafe_b64encode(json.dumps({"role": role}).encode("utf-8")).decode("ascii").rstrip("=")
    return f"{header}.{payload}.signature"


class AuthAndHwidTests(unittest.TestCase):
    def test_hwid_is_deterministic_sha256_and_hides_raw_identifier(self):
        raw_secret = "RAW-MACHINE-GUID-99887766"
        first = compute_hwid(raw_override=raw_secret)
        second = compute_hwid(raw_override=raw_secret)
        other = compute_hwid(raw_override="DIFFERENT-PC-GUID")
        self.assertEqual(first, second)
        self.assertNotEqual(first, other)
        self.assertRegex(first, r"^[0-9a-f]{64}$")
        self.assertNotIn(raw_secret.lower(), first)

    def test_client_config_rejects_service_role_keys_and_non_https(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "config.local.json").write_text(
                json.dumps({
                    "supabase_url": "https://demo.supabase.co",
                    "supabase_anon_key": _fake_jwt("service_role"),
                }),
                encoding="utf-8",
            )
            with patch.dict("os.environ", {"A2Z_SUPABASE_URL": "", "A2Z_SUPABASE_ANON_KEY": ""}):
                with self.assertRaisesRegex(AuthConfigError, "service_role"):
                    load_client_config(root)

            (root / "config.local.json").write_text(
                json.dumps({
                    "supabase_url": "http://insecure.supabase.co",
                    "supabase_anon_key": _fake_jwt("anon"),
                }),
                encoding="utf-8",
            )
            with patch.dict("os.environ", {"A2Z_SUPABASE_URL": "", "A2Z_SUPABASE_ANON_KEY": ""}):
                with self.assertRaisesRegex(AuthConfigError, "HTTPS"):
                    load_client_config(root)

            (root / "config.local.json").write_text(
                json.dumps({
                    "supabase_url": "https://demo.supabase.co/",
                    "supabase_anon_key": _fake_jwt("anon"),
                }),
                encoding="utf-8",
            )
            with patch.dict("os.environ", {"A2Z_SUPABASE_URL": "", "A2Z_SUPABASE_ANON_KEY": ""}):
                cfg = load_client_config(root)
                assert cfg is not None
                self.assertEqual(cfg.url, "https://demo.supabase.co")

    def test_login_enforces_one_user_one_pc_and_expiry(self):
        cfg = SupabaseClientConfig("https://demo.supabase.co", _fake_jwt("anon"))
        pc1 = compute_hwid(raw_override="pc-1")
        pc2 = compute_hwid(raw_override="pc-2")

        with patch("auth_service._supabase_rpc", return_value={
            "ok": True,
            "username": "alice",
            "session_token": "a" * 64,
            "expires_at": "2027-01-01T00:00:00Z",
            "newly_bound": True,
        }) as rpc:
            ok_res = login_with_hwid(cfg, "alice", "Secret123", hwid=pc1, device_label="Windows 11 · AMD64")
            self.assertTrue(ok_res.ok)
            assert ok_res.session is not None
            self.assertEqual(ok_res.session.hwid, pc1)
            self.assertTrue(ok_res.session.newly_bound)
            self.assertEqual(rpc.call_args.args[2], "a2z_client_login")
            self.assertEqual(rpc.call_args.args[3]["p_hwid"], pc1)

        with patch("auth_service._supabase_rpc", return_value={
            "ok": False,
            "code": "hwid_mismatch",
            "message": "This account is already bound to another PC.",
        }):
            blocked_pc2 = login_with_hwid(cfg, "alice", "Secret123", hwid=pc2)
            self.assertFalse(blocked_pc2.ok)
            self.assertEqual(blocked_pc2.code, "hwid_mismatch")
            self.assertIsNone(blocked_pc2.session)

        with patch("auth_service._supabase_rpc", return_value={
            "ok": False,
            "code": "account_expired",
            "message": "This account has expired.",
        }):
            expired = login_with_hwid(cfg, "alice", "Secret123", hwid=pc1)
            self.assertFalse(expired.ok)
            self.assertEqual(expired.code, "account_expired")

    def test_admin_user_and_hwid_controls_invoke_expected_rpcs(self):
        admin_cfg = SupabaseAdminConfig("https://demo.supabase.co", _fake_jwt("service_role"))
        with patch("auth_service._supabase_rpc") as rpc:
            rpc.return_value = {"ok": True, "username": "bob", "expires_at": "2027-01-10T00:00:00Z"}
            admin_create_user(admin_cfg, "bob", "Pass1234", days=30, notes="VIP")
            self.assertEqual(rpc.call_args.args[2], "a2z_admin_create_user")
            self.assertEqual(rpc.call_args.args[3]["p_days"], 30)

            admin_reset_hwid(admin_cfg, "bob")
            self.assertEqual(rpc.call_args.args[2], "a2z_admin_reset_hwid")

            admin_set_active(admin_cfg, "bob", False)
            self.assertEqual(rpc.call_args.args[2], "a2z_admin_set_active")
            self.assertFalse(rpc.call_args.args[3]["p_active"])

            admin_set_expiry(admin_cfg, "bob", None)
            self.assertEqual(rpc.call_args.args[2], "a2z_admin_set_expiry")
            self.assertIsNone(rpc.call_args.args[3]["p_days"])

            admin_delete_user(admin_cfg, "bob")
            self.assertEqual(rpc.call_args.args[2], "a2z_admin_delete_user")

            rpc.return_value = {"ok": True, "users": [{"username": "bob", "is_active": True}]}
            self.assertEqual(len(admin_list_users(admin_cfg)), 1)


class DesktopControllerSafetyTests(unittest.TestCase):
    def setUp(self):
        self.cfg = SupabaseClientConfig("https://demo.supabase.co", _fake_jwt("anon"))
        self.hwid = compute_hwid(raw_override="workstation-alpha")
        self.repo = Path(__file__).resolve().parents[1]

    def test_unauthenticated_controller_blocks_every_action(self):
        ctrl = DesktopController(self.repo, hwid=self.hwid, client_config=self.cfg)
        self.assertFalse(ctrl.snapshot()["authenticated"])
        self.assertFalse(ctrl.start_step(1)["ok"])
        self.assertFalse(ctrl.pro_scan()["ok"])
        self.assertFalse(ctrl.ultra_scan("g1.ai.pro")["ok"])
        self.assertFalse(ctrl.diagnose_android()["ok"])

    def test_paid_steps_require_explicit_approval_and_verified_identity(self):
        ctrl = DesktopController(self.repo, hwid=self.hwid, client_config=self.cfg)
        with patch("desktop_ui.login_with_hwid", return_value=auth_service.AuthResult(
            True, "ok", "Signed in",
            session=auth_service.AuthSession("operator1", "t" * 64, self.hwid),
        )):
            self.assertTrue(ctrl.login("operator1", "Secret123")["ok"])

        with patch("desktop_ui.verify_active_session", return_value=auth_service.AuthResult(
            True, "ok", "Active",
            session=auth_service.AuthSession("operator1", "t" * 64, self.hwid),
        )):
            # Paid Step 2 without explicit approval must fail closed
            denied = ctrl.start_step(2, approved=False)
            self.assertFalse(denied["ok"])
            self.assertIn("approval", denied["message"].lower())

            # Paid Step 2 with approval but without verified device/account must fail closed
            unverified = ctrl.start_step(2, approved=True)
            self.assertFalse(unverified["ok"])
            self.assertIn("verified", unverified["message"].lower())

    def test_revoked_or_reset_hwid_session_immediately_locks_workstation(self):
        ctrl = DesktopController(self.repo, hwid=self.hwid, client_config=self.cfg)
        ctrl.session = auth_service.AuthSession("operator1", "t" * 64, self.hwid)
        with patch("desktop_ui.verify_active_session", return_value=auth_service.AuthResult(
            False, "hwid_mismatch", "Device lock changed. Sign in again.",
        )):
            res = ctrl.start_step(1)
            self.assertFalse(res["ok"])
            self.assertIsNone(ctrl.session)
            self.assertFalse(ctrl.snapshot()["authenticated"])

    def test_non_stoppable_checkout_cannot_be_force_stopped(self):
        ctrl = DesktopController(self.repo, hwid=self.hwid, client_config=self.cfg)
        ctrl.busy = True
        ctrl.can_stop = False
        res = ctrl.stop_stoppable_job()
        self.assertFalse(res["ok"])

    def test_admin_account_allows_any_pc_and_regular_users_cannot_access_admin_panel(self):
        pc_a = compute_hwid(raw_override="pc-alpha")
        pc_b = compute_hwid(raw_override="pc-beta")

        with patch("auth_service._supabase_rpc", return_value={
            "ok": True,
            "username": "admin",
            "is_admin": True,
            "session_token": "f" * 64,
            "expires_at": None,
            "newly_bound": False,
        }):
            res_a = login_with_hwid(self.cfg, "admin", "AdminPass123", hwid=pc_a)
            res_b = login_with_hwid(self.cfg, "admin", "AdminPass123", hwid=pc_b)
            self.assertTrue(res_a.ok and res_b.ok)
            assert res_a.session is not None and res_b.session is not None
            self.assertTrue(res_a.session.is_admin)
            self.assertEqual(res_a.session.hwid_prefix, "ANY-PC")
            self.assertEqual(res_b.session.hwid_prefix, "ANY-PC")

        # Non-admin user must be blocked from every in-app Admin Panel action
        regular_session = auth_service.AuthSession("operator1", "u" * 64, self.hwid, is_admin=False)
        ctrl = DesktopController(self.repo, hwid=self.hwid, client_config=self.cfg)
        ctrl.session = regular_session
        with patch("desktop_ui.verify_active_session", return_value=auth_service.AuthResult(
            True, "ok", "Active", session=regular_session,
        )):
            self.assertFalse(ctrl.snapshot()["is_admin"])
            self.assertFalse(ctrl.admin_panel_list()["ok"])
            self.assertFalse(ctrl.admin_panel_create("newbie", "Pass1234", "2027-06-01")["ok"])
            self.assertFalse(ctrl.admin_panel_set_active("newbie", False)["ok"])
            self.assertFalse(ctrl.admin_panel_set_validation_date("newbie", "2027-09-01")["ok"])
            self.assertFalse(ctrl.admin_panel_reset_hwid("newbie")["ok"])
            self.assertFalse(ctrl.admin_panel_set_password("newbie", "NewPass123")["ok"])
            self.assertFalse(ctrl.admin_panel_delete("newbie")["ok"])

        # Admin user can create users, ban/unban, and set + update validation dates
        admin_session = auth_service.AuthSession("admin", "a" * 64, self.hwid, is_admin=True)
        ctrl.session = admin_session
        with patch("desktop_ui.verify_active_session", return_value=auth_service.AuthResult(
            True, "ok", "Active", session=admin_session,
        )), patch("auth_service._supabase_rpc") as rpc:
            self.assertTrue(ctrl.snapshot()["is_admin"])

            rpc.return_value = {"ok": True, "username": "user01", "expires_at": "2027-05-15T23:59:59+00:00"}
            created = ctrl.admin_panel_create("user01", "Pass1234", "2027-05-15", notes="VIP")
            self.assertTrue(created["ok"])
            self.assertEqual(rpc.call_args.args[2], "a2z_panel_create_user")
            self.assertEqual(rpc.call_args.args[3]["p_expires_at"], "2027-05-15T23:59:59+00:00")

            # Change an already-set validation date
            rpc.return_value = {"ok": True, "username": "user01", "expires_at": "2028-02-20T23:59:59+00:00"}
            changed = ctrl.admin_panel_set_validation_date("user01", "2028-02-20")
            self.assertTrue(changed["ok"])
            self.assertEqual(rpc.call_args.args[2], "a2z_panel_set_validation_date")
            self.assertEqual(rpc.call_args.args[3]["p_expires_at"], "2028-02-20T23:59:59+00:00")

            # Clear validation date to Lifetime
            rpc.return_value = {"ok": True, "username": "user01", "expires_at": None}
            cleared = ctrl.admin_panel_set_validation_date("user01", "")
            self.assertTrue(cleared["ok"])
            self.assertIsNone(rpc.call_args.args[3]["p_expires_at"])

            # Ban & unban user
            rpc.return_value = {"ok": True, "username": "user01", "is_active": False}
            self.assertTrue(ctrl.admin_panel_set_active("user01", False)["ok"])
            self.assertFalse(rpc.call_args.args[3]["p_active"])

            rpc.return_value = {"ok": True, "username": "user01", "is_active": True}
            self.assertTrue(ctrl.admin_panel_set_active("user01", True)["ok"])
            self.assertTrue(rpc.call_args.args[3]["p_active"])

    def test_validation_date_normalization_and_external_links_contract(self):
        self.assertEqual(normalize_validation_date("2027-11-30"), "2027-11-30T23:59:59+00:00")
        self.assertIsNone(normalize_validation_date(""))
        self.assertIsNone(normalize_validation_date("Lifetime"))
        self.assertIsNone(normalize_validation_date(None))
        with self.assertRaises(ValueError):
            normalize_validation_date("2027-02-30")

        with patch("os.startfile", create=True), patch("webbrowser.open"):
            self.assertTrue(open_system_browser("https://t.me/Whoiam31")["ok"])
            self.assertTrue(open_system_browser("https://t.me/a2zsurveys")["ok"])
            self.assertTrue(open_system_browser("https://t.me/a2zgameschat")["ok"])
            self.assertFalse(open_system_browser("https://evil.example.com")["ok"])
            self.assertFalse(open_system_browser("javascript:alert(1)")["ok"])

        html = (self.repo / "assets" / "ui" / "desktop.html").read_text(encoding="utf-8")
        self.assertIn("https://t.me/Whoiam31", html)
        self.assertIn("https://t.me/a2zsurveys", html)
        self.assertIn("https://t.me/a2zgameschat", html)
        self.assertIn('id="pane_admin"', html)
        self.assertIn('id="nav_admin_btn"', html)
        self.assertNotIn("Original:", html)
        self.assertNotIn("Maintained:", html)


class TuiLoginGateTests(unittest.IsolatedAsyncioTestCase):
    async def test_tui_pushes_operator_login_modal_when_supabase_is_configured(self):
        from tui import GoogleAITUI, OperatorLoginModal

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "config.local.json").write_text(
                json.dumps({
                    "supabase_url": "https://demo.supabase.co",
                    "supabase_anon_key": _fake_jwt("anon"),
                }),
                encoding="utf-8",
            )
            app = GoogleAITUI(repo=root)
            async with app.run_test(size=(100, 30)) as pilot:
                await pilot.pause()
                self.assertIsInstance(app.screen, OperatorLoginModal)


if __name__ == "__main__":
    unittest.main()
