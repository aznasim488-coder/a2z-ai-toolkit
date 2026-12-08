"""Offline regression tests for su and vu ADB root detection and execution."""
from __future__ import annotations

import base64
import io
import json
from pathlib import Path
import sqlite3
import unittest
from unittest.mock import MagicMock, patch

import android_root
import multiline_ultra
import plan_a_device
import ultra0


class AndroidVuRootTests(unittest.TestCase):
    def setUp(self):
        ultra0.ROOT_MODE = None
        plan_a_device.ROOT_MODE = None

    def tearDown(self):
        ultra0.ROOT_MODE = None
        plan_a_device.ROOT_MODE = None

    def test_parse_framed_output_strips_tty_prompts_and_echoed_commands(self):
        script = android_root.build_vu_framed_script("id")
        # Simulate full Android PTY transcript: h8q:/ $ -> vu -> root:/ # -> echoed line -> output
        simulated_pty = (
            "h8q:/ $ vu\r\n"
            f"root:/ # {script}\r\n"
            "__A2Z_ROOT_BEGIN__\r\n"
            "uid=0(root) gid=0(root) groups=0(root)\r\n"
            "\r\n"
            "__A2Z_ROOT_END__:0\r\n"
            "root:/ # exit\r\n"
            "h8q:/ $ exit\r\n"
        )
        ok, rc, out = android_root.parse_framed_output(simulated_pty)
        self.assertTrue(ok)
        self.assertEqual(rc, 0)
        self.assertEqual(out, "uid=0(root) gid=0(root) groups=0(root)")

    def test_detect_root_mode_supports_vu_c_when_su_missing(self):
        def fake_sh(*args, **kwargs):
            cmd = " ".join(str(a) for a in args)
            if cmd == "shell id":
                return "uid=2000(shell) gid=2000(shell)"
            if cmd == "root":
                return "adbd cannot run as root in production builds"
            if cmd == "shell su -c id":
                return "/system/bin/sh: su: inaccessible or not found"
            if cmd == "shell vu -c id </dev/null":
                return "uid=0(root) gid=0(root)"
            return ""

        mode, msg = android_root.detect_root_mode(fake_sh, sleep_fn=lambda _: None)
        self.assertEqual(mode, "vu_c")
        self.assertIn("vu", msg)

    def test_detect_root_mode_supports_piped_adb_shell_vu(self):
        def fake_sh(*args, **kwargs):
            cmd = " ".join(str(a) for a in args)
            if cmd == "shell id":
                return "uid=2000(shell)"
            if cmd in ("root", "shell su -c id", "shell vu -c id </dev/null"):
                return ""
            if cmd == "shell vu":
                self.assertIn("case \"$(id", kwargs.get("input_text", ""))
                return "__A2Z_ROOT_BEGIN__\nuid=0(root) gid=0(root)\n__A2Z_ROOT_END__:0\n"
            return ""

        mode, _ = android_root.detect_root_mode(fake_sh, sleep_fn=lambda _: None)
        self.assertEqual(mode, "vu_pipe")

    def test_detect_and_exec_interactive_adb_shell_then_send_vu(self):
        """Simulate emulator where root only works by opening `adb shell` and sending `vu`."""
        def fake_sh(*args, **kwargs):
            cmd = " ".join(str(a) for a in args)
            if cmd == "shell id":
                return "uid=2000(shell)"
            if cmd == "shell su -c id":
                raise RuntimeError("/system/bin/sh: su: inaccessible or not found")
            return ""

        written_Chunks: list[bytes] = []

        class FakeProc:
            def __init__(self):
                self.stdin = MagicMock()
                self.stdin.write.side_effect = lambda b: written_Chunks.append(b)

            def communicate(self, input_bytes=b"", timeout=None):
                written_Chunks.append(input_bytes)
                decoded = input_bytes.decode("utf-8")
                out_body = "ok" if "chmod 644" in decoded else "uid=0(root) gid=0(root)"
                pty_stdout = (
                    f"h8q:/ $ vu\r\nroot:/ # {decoded}\r\n"
                    f"__A2Z_ROOT_BEGIN__\r\n{out_body}\r\n__A2Z_ROOT_END__:0\r\n"
                ).encode("utf-8")
                return pty_stdout, b""

        with patch("android_root.subprocess.Popen", side_effect=lambda *a, **kw: FakeProc()), \
             patch("android_root.time.sleep"):
            with patch.object(ultra0, "sh", side_effect=fake_sh), \
                 patch.object(ultra0, "ADB", "adb.exe"), \
                 patch.object(ultra0, "SERIAL", "127.0.0.1:5555"), \
                 patch.object(ultra0.time, "sleep"):
                ultra0.ensure_root()
                self.assertEqual(ultra0.ROOT_MODE, "vu_tty")
                self.assertEqual(written_Chunks[0], b"vu\n")

                # Verify billing module chmod succeeds via the detected interactive vu mode
                def module_sh(*args, **kwargs):
                    c = " ".join(str(a) for a in args)
                    if c.startswith("shell if [ -L "):
                        return "present"
                    if c.startswith("shell test ! -L "):
                        raise RuntimeError("chmod: Operation not permitted")
                    return ""

                with patch.object(ultra0, "sh", side_effect=module_sh), \
                     patch.object(ultra0, "MODULE_B64", base64.b64encode(b"apk").decode()):
                    ultra0.ensure_module_apk()

    def test_unrooted_device_where_both_su_and_vu_fail_exits_cleanly(self):
        """When vu fails and shell stays uid=2000, guard returns 126 and ensure_root fails closed."""
        def fake_sh(*args, **kwargs):
            if " ".join(str(a) for a in args) == "shell id":
                return "uid=2000(shell)"
            return ""

        class NonRootProc:
            def __init__(self):
                self.stdin = MagicMock()

            def communicate(self, input_bytes=b"", timeout=None):
                # vu not found -> shell remains uid=2000 -> case guard sets rc=126
                pty_stdout = (
                    b"h8q:/ $ vu\r\n/system/bin/sh: vu: inaccessible or not found\r\n"
                    b"__A2Z_ROOT_BEGIN__\r\n\r\n__A2Z_ROOT_END__:126\r\n"
                )
                return pty_stdout, b""

        with patch("android_root.subprocess.Popen", side_effect=lambda *a, **kw: NonRootProc()), \
             patch("android_root.time.sleep"), \
             patch.object(ultra0, "sh", side_effect=fake_sh), \
             patch.object(ultra0, "ADB", "adb.exe"), \
             patch.object(ultra0, "SERIAL", "127.0.0.1:5555"), \
             patch.object(ultra0.time, "sleep"):
            with self.assertRaises(SystemExit):
                ultra0.ensure_root()
            self.assertIsNone(ultra0.ROOT_MODE)

    def test_query_library_purchases_falls_back_to_run_as_root_on_non_root_shell(self):
        root_calls: list[str] = []

        def fake_sh(*args, **kwargs):
            if args[0] == "shell" and "cp /data/data/" in args[1]:
                raise RuntimeError("cp: /data/data/com.android.vending/databases/library.db: Permission denied")
            if args[0] == "pull":
                local = Path(args[2])
                db = sqlite3.connect(local)
                try:
                    db.execute("create table ownership (doc_id text, account text, inapp_purchase_data text)")
                    payload = json.dumps({
                        "purchaseToken": "tok-vu-1",
                        "productIds": ["g1.30gb"],
                        "purchaseState": 0,
                    })
                    db.execute("insert into ownership values (?, ?, ?)", ("g1.30gb", "user@example.com", payload))
                    db.commit()
                finally:
                    db.close()
            return ""

        device = MagicMock()
        device.sh.side_effect = fake_sh
        device.run_as_root.side_effect = lambda cmd, **kw: (root_calls.append(cmd) or "")

        rows = multiline_ultra.query_library_purchases(device, "user@example.com")
        self.assertEqual([r["purchaseToken"] for r in rows], ["tok-vu-1"])
        self.assertTrue(any("chown 2000:2000" in c and "chmod 600" in c for c in root_calls))
        self.assertTrue(any(c.startswith("rm -f ") for c in root_calls))


if __name__ == "__main__":
    unittest.main()
