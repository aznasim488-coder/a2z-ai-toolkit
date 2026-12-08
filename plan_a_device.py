"""ADB, root, Frida and Google One helpers for Plan A."""

import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from android_root import detect_root_mode, exec_with_root_mode

PKG = "com.google.android.apps.subscriptions.red"
VENDING = "com.android.vending"
ADB = None
SERIAL = None
ROOT_MODE = None
FRIDA_PROCESS = None

ADB_CANDIDATES = [
    os.environ.get("ADB_PATH", ""),
    r"C:\Program Files\Netease\MuMuPlayer-12.0\shell\adb.exe",
    r"C:\Program Files\Netease\MuMuPlayerGlobal-12.0\shell\adb.exe",
    r"C:\Program Files\Netease\MuMu\emulator\nemu\vmonitor\bin\adb_server.exe",
    r"C:\Program Files\Netease\MuMu\nx_main\adb.exe",
    r"C:\Program Files (x86)\Netease\MuMuPlayer-12.0\shell\adb.exe",
    "adb.exe", "adb",
    os.path.expanduser("~/Library/Android/sdk/platform-tools/adb"),
    "/opt/homebrew/bin/adb", "/usr/local/bin/adb", "/usr/bin/adb",
]


def find_adb():
    for candidate in ADB_CANDIDATES:
        if not candidate:
            continue
        if candidate in ("adb", "adb.exe") or Path(candidate).exists():
            try:
                subprocess.run([candidate, "version"], capture_output=True, timeout=5)
                return candidate
            except Exception:
                continue
    sys.exit("ADB was not found. Install Android Platform-Tools and add them to PATH.")


def sh(*args, timeout=60, check=False, input_text=None):
    command = [ADB] + (["-s", SERIAL] if SERIAL else []) + list(args)
    io_kwargs = (
        {"input": input_text.encode("utf-8")}
        if input_text is not None
        else {"stdin": subprocess.DEVNULL}
    )
    result = subprocess.run(command, capture_output=True, timeout=timeout, **io_kwargs)
    if check and result.returncode != 0:
        raise RuntimeError(result.stderr.decode("utf-8", "ignore")[:300])
    return result.stdout.decode("utf-8", "ignore").strip()


def note(message):
    print("   %s" % message, flush=True)


def ok(message):
    print("   [OK] %s" % message, flush=True)


def warn(message):
    print("   [!] %s" % message, flush=True)


def pick_device():
    global SERIAL, ROOT_MODE
    ROOT_MODE = None
    output = sh("devices")
    lines = [line for line in output.splitlines()[1:] if "\tdevice" in line]
    if not lines:
        for port in ("16384", "7555", "16416", "62001", "21503", "5555"):
            try:
                sh("connect", "127.0.0.1:%s" % port, timeout=10)
            except Exception:
                pass
            output = sh("devices")
            lines = [line for line in output.splitlines()[1:] if "\tdevice" in line]
            if lines:
                note("Connected to the local emulator on port %s." % port)
                break
    if not lines:
        sys.exit("No Android device was detected. Start MuMu and enable ADB debugging.")
    SERIAL = lines[0].split("\t")[0]
    ok("Android connected via %s." % SERIAL)


def ensure_root():
    global ROOT_MODE
    mode, msg = detect_root_mode(
        sh,
        adb_path=ADB,
        serial=SERIAL,
        try_adb_root=True,
        sleep_fn=time.sleep,
    )
    if not mode:
        sys.exit("Android root access is unavailable. Enable root in MuMu settings and restart the emulator.")
    ROOT_MODE = mode
    if msg:
        note(msg)


def run_as_root(command, timeout=60, check=False):
    global ROOT_MODE
    if ROOT_MODE:
        return exec_with_root_mode(
            ROOT_MODE, command, sh, adb_path=ADB, serial=SERIAL, timeout=timeout, check=check,
        )
    if check:
        try:
            return exec_with_root_mode(
                "su", command, sh, adb_path=ADB, serial=SERIAL, timeout=timeout, check=True,
            )
        except RuntimeError as su_err:
            mode, _ = detect_root_mode(
                sh, adb_path=ADB, serial=SERIAL, try_adb_root=False, sleep_fn=time.sleep,
            )
            if mode and mode != "su":
                ROOT_MODE = mode
                return exec_with_root_mode(
                    mode, command, sh, adb_path=ADB, serial=SERIAL, timeout=timeout, check=True,
                )
            raise su_err
    mode, _ = detect_root_mode(
        sh, adb_path=ADB, serial=SERIAL, try_adb_root=False, sleep_fn=time.sleep,
    )
    chosen = mode or "su"
    if mode:
        ROOT_MODE = mode
    return exec_with_root_mode(
        chosen, command, sh, adb_path=ADB, serial=SERIAL, timeout=timeout, check=False,
    )


def kill_frida_processes():
    cmd = "ps -A | grep frida | awk '{print $2}' | xargs -r kill -9"
    sh("shell", cmd)
    if ROOT_MODE not in (None, "direct"):
        try:
            run_as_root(cmd, timeout=15)
        except Exception:
            pass


def stop_frida_server():
    global FRIDA_PROCESS
    if FRIDA_PROCESS and FRIDA_PROCESS.poll() is None:
        try:
            FRIDA_PROCESS.terminate()
            FRIDA_PROCESS.wait(timeout=3)
        except Exception:
            try:
                FRIDA_PROCESS.kill()
            except Exception:
                pass
    FRIDA_PROCESS = None
    kill_frida_processes()


def ensure_frida_server(port=27042):
    """Match the host Frida version and keep the server running through an ADB session."""
    global FRIDA_PROCESS
    stop_frida_server()
    try:
        import frida
        version = frida.__version__
    except Exception:
        sys.exit("Frida was not found. Install it with pip install -r requirements.txt.")
    remote = "/data/local/tmp/frida-server-%s" % version
    if not sh("shell", "ls %s 2>/dev/null" % remote):
        abi = sh("shell", "getprop ro.product.cpu.abi") or "arm64-v8a"
        arch = {
            "arm64-v8a": "arm64", "armeabi-v7a": "arm", "armeabi": "arm",
            "x86_64": "x86_64", "x86": "x86",
        }.get(abi, "arm64")
        import lzma
        import urllib.request
        url = (
            "https://github.com/frida/frida/releases/download/%s/"
            "frida-server-%s-android-%s.xz" % (version, version, arch)
        )
        note("Downloading %s" % url)
        packed = Path(tempfile.gettempdir()) / "plan-a-frida-server.xz"
        raw = Path(tempfile.gettempdir()) / "plan-a-frida-server"
        with urllib.request.urlopen(url, timeout=120) as response, open(packed, "wb") as target:
            target.write(response.read())
        with lzma.open(packed, "rb") as source, open(raw, "wb") as target:
            target.write(source.read())
        sh("push", str(raw), remote, timeout=180, check=True)
        sh("shell", "chmod 755 %s" % remote, check=True)
    if ROOT_MODE == "direct" or "uid=0" in sh("shell", "id"):
        command = [ADB] + (["-s", SERIAL] if SERIAL else []) + [
            "shell", "%s -l 0.0.0.0:%d" % (remote, port),
        ]
        FRIDA_PROCESS = subprocess.Popen(
            command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
    else:
        FRIDA_PROCESS = None
        run_as_root(
            "nohup %s -D -l 0.0.0.0:%d </dev/null >/dev/null 2>&1 & sleep 1" % (remote, port),
            timeout=15,
        )
    for _ in range(30):
        if ":%d" % port in sh("shell", "ss -ltn | grep %d" % port):
            ok("frida-server %s is listening on port %d." % (version, port))
            return
        if FRIDA_PROCESS is not None and FRIDA_PROCESS.poll() is not None:
            break
        time.sleep(0.5)
    stop_frida_server()
    sys.exit("Could not start frida-server. Check Android root access and the forwarded port.")


def ensure_vending():
    if sh("shell", "pidof %s" % VENDING):
        return
    sh("shell", "monkey -p %s -c android.intent.category.LAUNCHER 1" % VENDING, timeout=30)
    for _ in range(20):
        time.sleep(1)
        if sh("shell", "pidof %s" % VENDING):
            time.sleep(2)
            return
    warn("Google Play Store did not start. Open it on Android and retry.")


def ensure_network():
    proxy = sh("shell", "settings get global http_proxy")
    if proxy and proxy not in ("null", ":0"):
        sh("shell", "settings put global http_proxy :0")
        warn("Cleared the Android proxy (previous value: %s)." % proxy)
    for package in ("com.github.metacubex.clash.meta", "com.github.kr328.clash"):
        if sh("shell", "pm list packages | grep -q %s && echo yes" % package):
            sh("shell", "am force-stop %s" % package)
            warn("Temporarily stopped %s." % package)


def launch_app():
    sh("shell", "am force-stop %s" % PKG)
    time.sleep(1)
    sh("shell", "monkey -p %s -c android.intent.category.LAUNCHER 1" % PKG)
    for attempt in range(25):
        time.sleep(1)
        pid = sh("shell", "pidof %s" % PKG)
        if pid.strip().isdigit():
            if attempt >= 3:
                time.sleep(2)
            return int(pid)
    sh("shell", "am start -n %s/%s.LauncherActivity" % (PKG, PKG))
    for _ in range(10):
        time.sleep(1)
        pid = sh("shell", "pidof %s" % PKG)
        if pid.strip().isdigit():
            time.sleep(2)
            return int(pid)
    return 0
