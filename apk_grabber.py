#!/usr/bin/env python3
"""
APK Grabber — paste a Google Play link, get an installable APK / XAPK / APKS.

Download engine : apkeep (brew install apkeep)
Split merging   : APKEditor (auto-downloaded on first use)
Signing         : apksigner + zipalign from Android SDK build-tools (Unity's bundled SDK works)
"""

import json
import os
import queue
import re
import shutil
import subprocess
import threading
import time
import urllib.request
import webbrowser
import zipfile
from glob import glob
from pathlib import Path
from urllib.parse import urlparse, parse_qs

import tkinter as tk
from tkinter import ttk, filedialog, messagebox

APP_NAME = "APKGrabber"
APP_DIR = Path.home() / "Library" / "Application Support" / APP_NAME
BIN_DIR = APP_DIR / "bin"
WORK_DIR = APP_DIR / "work"
CONFIG_PATH = APP_DIR / "config.json"
KEYCHAIN_SERVICE = APP_NAME

APKEDITOR_VERSION = "1.4.9"
APKEDITOR_URL = (f"https://github.com/REAndroid/APKEditor/releases/download/"
                 f"V{APKEDITOR_VERSION}/APKEditor-{APKEDITOR_VERSION}.jar")

DEVICES = [
    ("px_9a", "Pixel 9a (arm64)"),
    ("sm_s25u", "Galaxy S25 Ultra (arm64)"),
    ("sm_s20_plus", "Galaxy S20+ (arm64/armv7)"),
    ("nothing_p1", "Nothing Phone 1 (arm64/armv7)"),
    ("rm_note_12_4g", "Redmi Note 12 4G (arm64/armv7)"),
    ("sm_a13_5g", "Galaxy A13 5G (armv7 only)"),
    ("px_tablet", "Pixel Tablet (arm64)"),
    ("google_kiwi_x86_64", "Play Games on PC (x86_64 + arm)"),
]

SOURCES = ["Google Play", "APKPure"]
FORMATS = [
    "XAPK (keeps original signature)",
    "Single APK (merged + re-signed)",
    "APKS for SAI (keeps original signature)",
    "Raw files (folder)",
]

EXTRA_PATH = ["/opt/homebrew/bin", "/usr/local/bin", str(Path.home() / ".cargo" / "bin")]


# --------------------------------------------------------------------------- helpers

def ensure_dirs():
    for d in (APP_DIR, BIN_DIR, WORK_DIR):
        d.mkdir(parents=True, exist_ok=True)


def load_config():
    defaults = {
        "email": "",
        "device": "px_9a",
        "source": SOURCES[0],
        "format": FORMATS[0],
        "fallback_apkpure": True,      # if Play has nothing, auto-retry via APKPure
        "outdir": str(Path.home() / "Downloads"),
        "keystore_mode": "debug",      # "debug" or "custom"
        "keystore_path": "",
        "keystore_alias": "",
    }
    try:
        defaults.update(json.loads(CONFIG_PATH.read_text()))
    except Exception:
        pass
    return defaults


def save_config(cfg):
    CONFIG_PATH.write_text(json.dumps(cfg, indent=2))


def keychain_get(account):
    try:
        r = subprocess.run(["security", "find-generic-password", "-s", KEYCHAIN_SERVICE,
                            "-a", account, "-w"], capture_output=True, text=True)
        return r.stdout.strip() if r.returncode == 0 else ""
    except Exception:
        return ""


def keychain_set(account, secret):
    subprocess.run(["security", "add-generic-password", "-U", "-s", KEYCHAIN_SERVICE,
                    "-a", account, "-w", secret], capture_output=True)


def parse_package(text):
    """Accepts a Play URL, a market:// link, or a bare package name."""
    text = text.strip()
    if not text:
        return None
    if "://" in text:
        q = parse_qs(urlparse(text).query)
        if "id" in q:
            text = q["id"][0]
        else:
            return None
    m = re.fullmatch(r"[A-Za-z][\w]*(\.[A-Za-z_][\w]*)+", text)
    return text if m else None


# --------------------------------------------------------------- Google sign-in capture
# Opens a clean Chrome window with remote debugging on, lets the user sign in to
# accounts.google.com/EmbeddedSetup, and reads the oauth_token cookie over the
# Chrome DevTools Protocol — no manual DevTools/cookie copying needed.

SIGNIN_URL = "https://accounts.google.com/EmbeddedSetup"
SIGNIN_PROFILE = APP_DIR / "signin-profile"
CHROME_CANDIDATES = [
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "/Applications/Chromium.app/Contents/MacOS/Chromium",
    "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
    "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
]


def find_chrome():
    for p in CHROME_CANDIDATES + [str(Path.home() / p.lstrip("/")) for p in CHROME_CANDIDATES]:
        if os.path.exists(p):
            return p
    return None


class _MiniWS:
    """Just enough of a WebSocket client (RFC 6455) to talk to Chrome's DevTools."""

    def __init__(self, url, timeout=10):
        import base64, socket
        u = urlparse(url)
        self.sock = socket.create_connection((u.hostname, u.port), timeout=timeout)
        key = base64.b64encode(os.urandom(16)).decode()
        self.sock.sendall((f"GET {u.path} HTTP/1.1\r\nHost: {u.hostname}:{u.port}\r\n"
                           f"Upgrade: websocket\r\nConnection: Upgrade\r\n"
                           f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n").encode())
        head = b""
        while b"\r\n\r\n" not in head:
            chunk = self.sock.recv(1)
            if not chunk:
                raise ConnectionError("DevTools closed the connection")
            head += chunk
        if b" 101 " not in head.split(b"\r\n")[0]:
            raise ConnectionError("DevTools refused the WebSocket upgrade")

    def _read(self, n):
        buf = b""
        while len(buf) < n:
            chunk = self.sock.recv(n - len(buf))
            if not chunk:
                raise ConnectionError("DevTools connection closed")
            buf += chunk
        return buf

    def send(self, text):
        data = text.encode()
        mask = os.urandom(4)
        n = len(data)
        hdr = bytearray([0x81])
        if n < 126:
            hdr.append(0x80 | n)
        elif n < 65536:
            hdr.append(0x80 | 126); hdr += n.to_bytes(2, "big")
        else:
            hdr.append(0x80 | 127); hdr += n.to_bytes(8, "big")
        self.sock.sendall(bytes(hdr) + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(data)))

    def recv(self):
        msg = b""
        while True:
            b1, b2 = self._read(2)
            n = b2 & 0x7F
            if n == 126:
                n = int.from_bytes(self._read(2), "big")
            elif n == 127:
                n = int.from_bytes(self._read(8), "big")
            mask = self._read(4) if b2 & 0x80 else None
            payload = self._read(n)
            if mask:
                payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
            op = b1 & 0x0F
            if op == 0x8:
                raise ConnectionError("DevTools connection closed")
            if op in (0x9, 0xA):          # ping/pong: ignore
                continue
            msg += payload
            if b1 & 0x80:
                return msg.decode("utf-8", "replace")

    def close(self):
        try:
            self.sock.close()
        except Exception:
            pass


def capture_oauth_token(status, cancel, timeout=600, reset=False):
    """Launch Chrome, wait for the user to sign in, return the oauth2_4/... token (or None).
    reset=True wipes the saved sign-in profile first (use to switch accounts / recover)."""
    import socket
    chrome = find_chrome()
    if not chrome:
        raise RuntimeError("Google Chrome (or Chromium/Edge/Brave) wasn't found in /Applications.")
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    # Persistent, dedicated profile: you stay signed in, so later runs are just
    # "pick the account → I agree", no password re-entry. (Chrome blocks remote
    # debugging on your real/default profile, so we can't reuse that one.)
    profile = SIGNIN_PROFILE
    if reset:
        shutil.rmtree(profile, ignore_errors=True)
    profile.mkdir(parents=True, exist_ok=True)
    proc = subprocess.Popen([chrome, f"--user-data-dir={profile}", f"--remote-debugging-port={port}",
                             "--no-first-run", "--no-default-browser-check", "--new-window", SIGNIN_URL],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    ws = None

    def cdp(method, params=None):
        nonlocal ws
        if ws is None:
            ws = _MiniWS(ws_url)
        cdp.mid = getattr(cdp, "mid", 0) + 1
        ws.send(json.dumps({"id": cdp.mid, "method": method, "params": params or {}}))
        while True:
            reply = json.loads(ws.recv())
            if reply.get("id") == cdp.mid:
                return reply

    try:
        status("Waiting for Chrome…")
        ws_url, t0 = None, time.time()
        while not ws_url and time.time() - t0 < 20:
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/json/version", timeout=2) as r:
                    ws_url = json.loads(r.read())["webSocketDebuggerUrl"]
            except Exception:
                time.sleep(0.5)
        if not ws_url:
            raise RuntimeError("Couldn't connect to Chrome. Quit any stuck Chrome sign-in window and retry.")

        # Clear any leftover oauth_token from a previous sign-in. It's single-use, so
        # a stale one would be grabbed and fail the exchange ("takes a login but doesn't work").
        try:
            for c in cdp("Storage.getCookies")["result"]["cookies"]:
                if c.get("name") == "oauth_token":
                    cdp("Network.deleteCookies",
                        {"name": "oauth_token", "domain": c.get("domain", ""), "path": c.get("path", "/")})
        except (OSError, ConnectionError, ValueError, KeyError):
            if ws:
                ws.close()
            ws = None

        status("Sign in in the Chrome window, then tap “I agree”…")
        t0 = time.time()
        while time.time() - t0 < timeout:
            if cancel.is_set():
                return None
            if proc.poll() is not None:
                raise RuntimeError("The Chrome window was closed before sign-in finished.")
            try:
                for c in cdp("Storage.getCookies")["result"]["cookies"]:
                    if c.get("name") == "oauth_token" and c.get("value", "").startswith("oauth2_4/"):
                        return c["value"]
            except (OSError, ConnectionError, ValueError, KeyError):
                if ws:
                    ws.close()
                ws = None
            time.sleep(1.5)
        raise RuntimeError("Timed out waiting for sign-in.")
    finally:
        if ws:
            ws.close()
        proc.terminate()                       # closes the window, keeps the profile on disk
        try:
            proc.wait(timeout=5)
        except Exception:
            proc.kill()


def exchange_oauth_for_aas(email, oauth_token):
    """Runs apkeep to swap a one-time oauth2_4/ token for a long-lived aas_et/ token.
    Returns (aas_token or None, apkeep output)."""
    apkeep = find_exe("apkeep")
    if not apkeep:
        raise RuntimeError("apkeep missing. Install it first:  brew install apkeep")
    r = subprocess.run([apkeep, "-e", email, "--oauth-token", oauth_token],
                       capture_output=True, text=True)
    out = r.stdout + r.stderr
    m = re.search(r"aas_et/\S+", out)
    return (m.group(0) if m else None), out


def find_exe(name):
    path = os.environ.get("PATH", "") + os.pathsep + os.pathsep.join(EXTRA_PATH)
    return shutil.which(name, path=path)


def find_java():
    candidates = []
    if os.environ.get("JAVA_HOME"):
        candidates.append(Path(os.environ["JAVA_HOME"]) / "bin" / "java")
    try:
        r = subprocess.run(["/usr/libexec/java_home"], capture_output=True, text=True)
        if r.returncode == 0 and r.stdout.strip():
            candidates.append(Path(r.stdout.strip()) / "bin" / "java")
    except Exception:
        pass
    candidates += [Path(p) for p in sorted(glob(
        "/Applications/Unity/Hub/Editor/*/PlaybackEngines/AndroidPlayer/OpenJDK/bin/java"), reverse=True)]
    candidates.append(Path("/Applications/Android Studio.app/Contents/jbr/Contents/Home/bin/java"))
    w = find_exe("java")
    if w:
        candidates.append(Path(w))
    for c in candidates:
        if c.exists():
            try:  # /usr/bin/java is a stub that fails when no JDK is installed
                if subprocess.run([str(c), "-version"], capture_output=True).returncode == 0:
                    return str(c)
            except Exception:
                continue
    return None


def _ver_key(p):
    return [int(x) if x.isdigit() else 0 for x in re.split(r"[.\-]", Path(p).name)]


def find_build_tools():
    roots = []
    for env in ("ANDROID_HOME", "ANDROID_SDK_ROOT"):
        if os.environ.get(env):
            roots.append(os.environ[env])
    roots.append(str(Path.home() / "Library" / "Android" / "sdk"))
    roots += sorted(glob("/Applications/Unity/Hub/Editor/*/PlaybackEngines/AndroidPlayer/SDK"), reverse=True)
    for root in roots:
        bts = [d for d in glob(os.path.join(root, "build-tools", "*"))
               if os.path.exists(os.path.join(d, "apksigner"))]
        if bts:
            return max(bts, key=_ver_key)
    return None


def human_size(n):
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024:
            return f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TB"


# --------------------------------------------------------------------------- pipeline

class PipelineError(Exception):
    pass


class Pipeline:
    def __init__(self, cfg, log, aas_token, ks_pass, key_pass):
        self.cfg = cfg
        self.log = log
        self.aas_token = aas_token
        self.ks_pass = ks_pass
        self.key_pass = key_pass
        self.java = None
        self.build_tools = None

    # ---- process runner
    def run(self, cmd, cwd=None, secret=None):
        shown = " ".join(cmd)
        if secret:
            shown = shown.replace(secret, "••••")
        self.log(f"$ {shown}")
        env = dict(os.environ)
        env["PATH"] = env.get("PATH", "") + os.pathsep + os.pathsep.join(EXTRA_PATH)
        if self.java:  # apksigner/zipalign wrappers look for java on PATH / JAVA_HOME
            env["PATH"] = str(Path(self.java).parent) + os.pathsep + env["PATH"]
            env.setdefault("JAVA_HOME", str(Path(self.java).parent.parent))
        p = subprocess.Popen(cmd, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                             text=True, env=env, bufsize=1)
        out = []
        for line in p.stdout:
            for part in line.replace("\r", "\n").splitlines():
                part = part.strip()
                if part:
                    out.append(part)
                    self.log("  " + part)
        p.wait()
        if p.returncode != 0:
            raise PipelineError(f"{Path(cmd[0]).name} failed (exit {p.returncode})")
        return "\n".join(out)

    # ---- tool setup
    def need_java(self):
        if not self.java:
            self.java = find_java()
            if not self.java:
                raise PipelineError("Java not found. Install a JDK (brew install openjdk) "
                                    "or Unity's Android module, which bundles OpenJDK.")
        return self.java

    def need_build_tools(self):
        if not self.build_tools:
            self.build_tools = find_build_tools()
            if not self.build_tools:
                raise PipelineError("Android build-tools (apksigner) not found. Install via Android "
                                    "Studio SDK Manager or Unity Hub's Android Build Support.")
        return self.build_tools

    def need_apkeditor(self):
        jar = BIN_DIR / f"APKEditor-{APKEDITOR_VERSION}.jar"
        if not jar.exists():
            self.log(f"Downloading APKEditor {APKEDITOR_VERSION} (one-time)…")
            tmp = jar.with_suffix(".part")
            urllib.request.urlretrieve(APKEDITOR_URL, tmp)
            tmp.rename(jar)
        return str(jar)

    # ---- main entry
    def execute(self, pkg):
        apkeep = find_exe("apkeep")
        if not apkeep:
            raise PipelineError("apkeep not found. Install it with:  brew install apkeep")

        job = WORK_DIR / f"{pkg}-{int(time.time())}"
        job.mkdir(parents=True)
        try:
            self.download(apkeep, pkg, job)
            files = self.collect(pkg, job)
            meta = self.read_meta(files["base"])
            self.log(f"Package: {pkg}  version: {meta.get('version_name', '?')}  "
                     f"({len(files['splits'])} splits, {len(files['obbs'])} OBB)")
            out = self.produce(pkg, files, meta, job)
            self.log(f"✅ Done: {out}")
            return out
        finally:
            shutil.rmtree(job, ignore_errors=True)

    def download(self, apkeep, pkg, job):
        dl = job / "dl"
        dl.mkdir()
        if self.cfg["source"] == "Google Play":
            email = self.cfg.get("email", "").strip()
            if not email or not self.aas_token:
                raise PipelineError("Google Play needs an account. Open Settings → Google account.")
            opts = f"device={self.cfg['device']},split_apk=true,include_additional_files=true"
            if not self.aas_token.startswith("aas_"):
                raise PipelineError("Saved token doesn't look like an AAS token (should start with "
                                    "aas_et/). Redo Settings → Google account → Get AAS token.")
            login_failed = False
            try:
                self.run([apkeep, "-a", pkg, "-d", "google-play", "-e", email,
                          "-t", self.aas_token, "-o", opts, str(dl)], secret=self.aas_token)
            except PipelineError:
                login_failed = True

            if not any(dl.rglob("*")):
                # Nothing from Play. Region-locks (tied to the account's country),
                # paid apps, and device mismatches all land here. APKPure mirrors APKs
                # globally and ignores Play region-locks, so fall back to it unless the
                # user turned that off.
                fallback = self.cfg.get("fallback_apkpure", True)
                if not fallback:
                    if login_failed:
                        raise PipelineError("Google Play login failed. Usually the AAS token is wrong, "
                                            "was made with a different email, or the account is a Google "
                                            "Workspace account. Use a personal @gmail.com account and "
                                            "redo Get AAS token.")
                    return   # app unavailable on Play; collect() reports it with guidance
                if login_failed:
                    self.log("Google Play login failed — trying APKPure instead…")
                else:
                    self.log("Not available on Google Play for this account "
                             "(region-locked / paid / device profile). Trying APKPure…")
                self._download_apkpure(apkeep, pkg, dl)
        else:
            self._download_apkpure(apkeep, pkg, dl)

    def _download_apkpure(self, apkeep, pkg, dl):
        try:
            self.run([apkeep, "-a", pkg, "-d", "apk-pure", str(dl)])
        except PipelineError:
            pass   # collect() reports the empty-result case with guidance

    def collect(self, pkg, job):
        """Normalise whatever apkeep produced into base / splits / obbs."""
        dl = job / "dl"
        all_files = [p for p in dl.rglob("*") if p.is_file()]
        if not all_files:
            raise PipelineError(
                "Nothing was downloaded — not on Google Play for this account and not on APKPure.\n"
                "• Region-locked: Play availability follows your Google account's COUNTRY, which "
                "can't be changed from here. APKPure was already tried and didn't have it either.\n"
                "• Try a different device profile in Settings (some apps are device-locked).\n"
                "• Paid or DRM apps can't be downloaded.\n"
                "• For the Play version of a region-locked app you need a Google account whose Play "
                "country is a region where the app is offered (set during account creation).")

        xapks = [p for p in all_files if p.suffix.lower() in (".xapk", ".apks", ".apkm")]
        if xapks:  # APKPure bundle → unpack it
            ex = job / "unpacked"
            with zipfile.ZipFile(xapks[0]) as z:
                z.extractall(ex)
            all_files = [p for p in ex.rglob("*") if p.is_file()]

        apks = [p for p in all_files if p.suffix.lower() == ".apk"]
        obbs = [p for p in all_files if p.suffix.lower() == ".obb"]
        if not apks:
            raise PipelineError("Download finished but no APK was found.")

        base = None
        for name in (f"{pkg}.apk", "base.apk"):
            base = next((p for p in apks if p.name == name), None)
            if base:
                break
        if base is None:  # fall back: the one without "config." in its name, else biggest
            non_cfg = [p for p in apks if "config." not in p.name and "split_" not in p.name]
            base = max(non_cfg or apks, key=lambda p: p.stat().st_size)

        splits = []
        for p in apks:
            if p == base:
                continue
            sid = p.stem
            if sid.startswith(pkg + "."):
                sid = sid[len(pkg) + 1:]
            splits.append((sid, p))
        return {"base": base, "splits": splits, "obbs": obbs}

    def read_meta(self, base_apk):
        meta = {}
        try:
            aapt2 = os.path.join(self.need_build_tools(), "aapt2")
        except PipelineError:
            return meta
        if not os.path.exists(aapt2):
            return meta
        r = subprocess.run([aapt2, "dump", "badging", str(base_apk)], capture_output=True, text=True)
        txt = r.stdout
        grab = lambda pat: (re.search(pat, txt) or [None, None])[1]
        meta["version_code"] = grab(r"versionCode='(\d+)'")
        meta["version_name"] = grab(r"versionName='([^']*)'")
        meta["min_sdk"] = grab(r"(?:minSdkVersion|sdkVersion):'(\d+)'")
        meta["target_sdk"] = grab(r"targetSdkVersion:'(\d+)'")
        meta["label"] = grab(r"application-label:'([^']*)'")
        meta["permissions"] = re.findall(r"uses-permission: name='([^']+)'", txt)
        return {k: v for k, v in meta.items() if v}

    # ---- outputs
    def out_name(self, pkg, meta, ext):
        ver = re.sub(r"[^\w.\-]", "_", meta.get("version_name", ""))
        name = f"{pkg}_{ver}" if ver else pkg
        target = Path(self.cfg["outdir"]).expanduser() / f"{name}{ext}"
        i = 2
        while target.exists():
            target = target.with_name(f"{name} ({i}){ext}")
            i += 1
        return target

    def produce(self, pkg, files, meta, job):
        fmt = self.cfg["format"]
        Path(self.cfg["outdir"]).expanduser().mkdir(parents=True, exist_ok=True)
        if fmt.startswith("XAPK"):
            return self.make_xapk(pkg, files, meta)
        if fmt.startswith("APKS"):
            return self.make_apks(pkg, files, meta)
        if fmt.startswith("Single"):
            return self.make_single(pkg, files, meta, job)
        return self.make_raw(pkg, files, meta)

    def make_xapk(self, pkg, files, meta):
        out = self.out_name(pkg, meta, ".xapk")
        self.log("Packing XAPK…")
        base_name = f"{pkg}.apk"
        entries = [(files["base"], base_name, "base")]
        entries += [(p, f"{sid}.apk", sid) for sid, p in files["splits"]]
        expansions = []
        total = sum(p.stat().st_size for p, _, _ in entries)
        with zipfile.ZipFile(out, "w", zipfile.ZIP_STORED) as z:
            for p, arc, _ in entries:
                z.write(p, arc)
            for obb in files["obbs"]:
                arc = f"Android/obb/{pkg}/{obb.name}"
                z.write(obb, arc)
                total += obb.stat().st_size
                expansions.append({"file": arc, "install_location": "EXTERNAL_STORAGE",
                                   "install_path": arc})
            manifest = {
                "xapk_version": 2,
                "package_name": pkg,
                "name": meta.get("label", pkg),
                "version_code": meta.get("version_code", "0"),
                "version_name": meta.get("version_name", "unknown"),
                "min_sdk_version": meta.get("min_sdk", "21"),
                "target_sdk_version": meta.get("target_sdk", meta.get("min_sdk", "21")),
                "permissions": meta.get("permissions", []),
                "split_configs": [sid for _, _, sid in entries if sid != "base"],
                "total_size": total,
                "split_apks": [{"file": arc, "id": sid} for _, arc, sid in entries],
            }
            if expansions:
                manifest["expansions"] = expansions
            z.writestr("manifest.json", json.dumps(manifest, indent=2), zipfile.ZIP_DEFLATED)
        return out

    def make_apks(self, pkg, files, meta):
        out = self.out_name(pkg, meta, ".apks")
        self.log("Packing APKS…")
        with zipfile.ZipFile(out, "w", zipfile.ZIP_STORED) as z:
            z.write(files["base"], "base.apk")
            for sid, p in files["splits"]:
                z.write(p, f"split_{sid}.apk")
        if files["obbs"]:
            self.copy_obbs(pkg, files, out.with_suffix(""))
        return out

    def make_raw(self, pkg, files, meta):
        out = self.out_name(pkg, meta, "")
        out.mkdir()
        shutil.copy2(files["base"], out / f"{pkg}.apk")
        for sid, p in files["splits"]:
            shutil.copy2(p, out / f"{sid}.apk")
        for obb in files["obbs"]:
            shutil.copy2(obb, out / obb.name)
        return out

    def copy_obbs(self, pkg, files, dest_base):
        obb_dir = Path(f"{dest_base}_obb") / pkg
        obb_dir.mkdir(parents=True, exist_ok=True)
        for obb in files["obbs"]:
            shutil.copy2(obb, obb_dir / obb.name)
        self.log(f"⚠️  OBB files saved to {obb_dir} — copy that folder to "
                 f"/sdcard/Android/obb/ on the phone.")

    def make_single(self, pkg, files, meta, job):
        out = self.out_name(pkg, meta, ".apk")
        if not files["splits"]:
            self.log("App is a single APK already — keeping the original signature.")
            shutil.copy2(files["base"], out)
        else:
            java = self.need_java()
            jar = self.need_apkeditor()
            bt = self.need_build_tools()
            merge_in = job / "merge_in"
            merge_in.mkdir()
            shutil.copy2(files["base"], merge_in / "base.apk")
            for sid, p in files["splits"]:
                shutil.copy2(p, merge_in / f"split_{sid}.apk")
            merged = job / "merged.apk"
            self.log("Merging splits with APKEditor…")
            self.run([java, "-jar", jar, "m", "-i", str(merge_in), "-o", str(merged)])
            aligned = job / "aligned.apk"
            zipalign = os.path.join(bt, "zipalign")
            if os.path.exists(zipalign):
                self.run([zipalign, "-p", "-f", "4", str(merged), str(aligned)])
            else:
                shutil.copy2(merged, aligned)
            self.sign(aligned, out, java, bt)
        if files["obbs"]:
            self.copy_obbs(pkg, files, out.with_suffix(""))
        return out

    def sign(self, src, dst, java, bt):
        apksigner = os.path.join(bt, "apksigner")
        if self.cfg.get("keystore_mode") == "custom":
            ks = self.cfg.get("keystore_path", "")
            alias = self.cfg.get("keystore_alias", "")
            ks_pass, key_pass = self.ks_pass, self.key_pass or self.ks_pass
            if not (ks and os.path.exists(ks) and alias and ks_pass):
                raise PipelineError("Custom keystore is incomplete. Check Settings → Signing.")
        else:
            ks = str(Path.home() / ".android" / "debug.keystore")
            alias, ks_pass, key_pass = "androiddebugkey", "android", "android"
            if not os.path.exists(ks):
                self.log("Creating debug keystore…")
                Path(ks).parent.mkdir(parents=True, exist_ok=True)
                keytool = str(Path(java).parent / "keytool")
                self.run([keytool, "-genkeypair", "-v", "-keystore", ks, "-storepass", "android",
                          "-alias", alias, "-keypass", "android", "-keyalg", "RSA", "-keysize",
                          "2048", "-validity", "10000", "-dname", "CN=Android Debug,O=Android,C=US"])
        self.log("Signing…")
        self.run([apksigner, "sign", "--ks", ks, "--ks-key-alias", alias,
                  "--ks-pass", f"pass:{ks_pass}", "--key-pass", f"pass:{key_pass}",
                  "--out", str(dst), str(src)], secret=ks_pass if ks_pass != "android" else None)
        idsig = Path(str(dst) + ".idsig")
        if idsig.exists():
            idsig.unlink()


# --------------------------------------------------------------------------- UI

class SettingsWindow(tk.Toplevel):
    def __init__(self, app):
        super().__init__(app.root)
        self.app = app
        self.title("Settings")
        self.resizable(False, False)
        self.transient(app.root)
        cfg = app.cfg
        pad = {"padx": 10, "pady": 4}

        nb = ttk.Notebook(self)
        nb.pack(fill="both", expand=True, padx=10, pady=10)

        # --- Google account tab
        g = ttk.Frame(nb, padding=10)
        nb.add(g, text="Google account")
        ttk.Label(g, text="Use a throwaway account — Google may ban accounts used with "
                          "unofficial clients.", foreground="#b45309", wraplength=440
                  ).grid(row=0, column=0, columnspan=3, sticky="w", pady=(0, 8))
        ttk.Label(g, text="Email").grid(row=1, column=0, sticky="w", **pad)
        self.email = tk.StringVar(value=cfg["email"])
        ttk.Entry(g, textvariable=self.email, width=40).grid(row=1, column=1, columnspan=2, sticky="we", **pad)

        ttk.Label(g, text="AAS token").grid(row=2, column=0, sticky="w", **pad)
        self.aas = tk.StringVar(value=app.aas_token)
        ttk.Entry(g, textvariable=self.aas, width=40, show="•").grid(row=2, column=1, columnspan=2, sticky="we", **pad)

        ttk.Separator(g).grid(row=3, column=0, columnspan=3, sticky="we", pady=8)
        ttk.Label(g, text="Don't have an AAS token? (easy way)", font=("", 12, "bold")
                  ).grid(row=4, column=0, columnspan=3, sticky="w")
        ttk.Label(g, text="Enter the email above, click the button, sign in with that account in the "
                          "Chrome window and tap “I agree”. The token is captured, exchanged and "
                          "saved automatically.", wraplength=440, justify="left"
                  ).grid(row=5, column=0, columnspan=3, sticky="w", pady=4)
        self.auto_btn = ttk.Button(g, text="Sign in with Chrome (automatic)", command=self.auto_signin)
        self.auto_btn.grid(row=6, column=0, sticky="w", **pad)
        ttk.Button(g, text="Switch / reset account",
                   command=lambda: self.auto_signin(reset=True)).grid(row=6, column=1, sticky="w", **pad)
        self.cancel_ev = threading.Event()
        self.bind("<Destroy>", lambda e: e.widget is self and self.cancel_ev.set())
        self.auto_status = tk.StringVar()
        ttk.Label(g, textvariable=self.auto_status, foreground="#2563eb", wraplength=440
                  ).grid(row=7, column=0, columnspan=3, sticky="w", padx=10)

        ttk.Label(g, text="Manual way (if the automatic one fails):", font=("", 12, "bold")
                  ).grid(row=8, column=0, columnspan=3, sticky="w", pady=(8, 0))
        steps = ("1. Click “Open Google sign-in” and open DevTools → Application → Cookies.\n"
                 "2. Sign in and tap “I agree”.\n"
                 "3. Under accounts.google.com, copy the oauth_token value (starts with oauth2_4/).\n"
                 "4. Paste it below and click “Get AAS token”.")
        ttk.Label(g, text=steps, justify="left").grid(row=9, column=0, columnspan=3, sticky="w", pady=4)
        ttk.Button(g, text="Open Google sign-in",
                   command=lambda: webbrowser.open(SIGNIN_URL)
                   ).grid(row=10, column=0, sticky="w", **pad)
        self.oauth = tk.StringVar()
        ttk.Entry(g, textvariable=self.oauth, width=28).grid(row=10, column=1, sticky="we", **pad)
        self.exchange_btn = ttk.Button(g, text="Get AAS token", command=self.exchange)
        self.exchange_btn.grid(row=10, column=2, **pad)

        ttk.Label(g, text="Device profile").grid(row=11, column=0, sticky="w", **pad)
        self.device = tk.StringVar(value=next((f"{k} — {v}" for k, v in DEVICES if k == cfg["device"]),
                                              f"{cfg['device']}"))
        ttk.Combobox(g, textvariable=self.device, width=38,
                     values=[f"{k} — {v}" for k, v in DEVICES]
                     ).grid(row=11, column=1, columnspan=2, sticky="we", **pad)

        self.fallback = tk.BooleanVar(value=cfg.get("fallback_apkpure", True))
        ttk.Checkbutton(g, text="If Google Play has nothing (region-locked etc.), auto-try APKPure",
                        variable=self.fallback).grid(row=12, column=0, columnspan=3, sticky="w", **pad)

        # --- Signing tab
        s = ttk.Frame(nb, padding=10)
        nb.add(s, text="Signing")
        ttk.Label(s, text="Only used for “Single APK (merged)”. Re-signed apps can't update over "
                          "the Play Store version.", wraplength=440).grid(row=0, column=0, columnspan=3, sticky="w")
        self.ks_mode = tk.StringVar(value=cfg["keystore_mode"])
        ttk.Radiobutton(s, text="Android debug keystore (~/.android/debug.keystore, auto-created)",
                        variable=self.ks_mode, value="debug").grid(row=1, column=0, columnspan=3, sticky="w", pady=(8, 2))
        ttk.Radiobutton(s, text="My own keystore", variable=self.ks_mode, value="custom"
                        ).grid(row=2, column=0, columnspan=3, sticky="w")
        self.ks_path = tk.StringVar(value=cfg["keystore_path"])
        self.ks_alias = tk.StringVar(value=cfg["keystore_alias"])
        self.ks_pass = tk.StringVar(value=app.ks_pass)
        self.key_pass = tk.StringVar(value=app.key_pass)
        ttk.Label(s, text="Keystore").grid(row=3, column=0, sticky="w", **pad)
        ttk.Entry(s, textvariable=self.ks_path, width=32).grid(row=3, column=1, **pad)
        ttk.Button(s, text="Browse…", command=self.pick_ks).grid(row=3, column=2, **pad)
        for i, (lbl, var, hide) in enumerate([("Alias", self.ks_alias, False),
                                              ("Keystore password", self.ks_pass, True),
                                              ("Key password", self.key_pass, True)]):
            ttk.Label(s, text=lbl).grid(row=4 + i, column=0, sticky="w", **pad)
            ttk.Entry(s, textvariable=var, width=32, show="•" if hide else "").grid(row=4 + i, column=1, **pad)

        # --- Tools tab
        t = ttk.Frame(nb, padding=10)
        nb.add(t, text="Tools")
        self.tools_lbl = ttk.Label(t, text="Checking…", justify="left", font=("Menlo", 11))
        self.tools_lbl.pack(anchor="w")
        threading.Thread(target=self.check_tools, daemon=True).start()

        bar = ttk.Frame(self)
        bar.pack(fill="x", padx=10, pady=(0, 10))
        ttk.Button(bar, text="Save", command=self.save).pack(side="right")
        ttk.Button(bar, text="Cancel", command=self.destroy).pack(side="right", padx=6)

    def check_tools(self):
        rows = [
            ("apkeep", find_exe("apkeep") or "MISSING → brew install apkeep"),
            ("java", find_java() or "MISSING → brew install openjdk"),
            ("build-tools", find_build_tools() or "MISSING → Android SDK / Unity Android module"),
            ("APKEditor", str(BIN_DIR / f"APKEditor-{APKEDITOR_VERSION}.jar")
             if (BIN_DIR / f"APKEditor-{APKEDITOR_VERSION}.jar").exists() else "downloads on first merge"),
        ]
        txt = "\n".join(f"{k:<12} {v}" for k, v in rows)
        self.after(0, lambda: self.tools_lbl.config(text=txt))

    def pick_ks(self):
        p = filedialog.askopenfilename(parent=self, title="Choose keystore",
                                       filetypes=[("Keystore", "*.keystore *.jks"), ("All", "*")])
        if p:
            self.ks_path.set(p)

    def _store_aas(self, email, token):
        """Put the AAS token in the field and persist it right away (Keychain + email in config)."""
        self.aas.set(token)
        self.oauth.set("")
        self.app.cfg["email"] = email
        save_config(self.app.cfg)
        self.app.aas_token = token
        keychain_set(f"aas:{email}", token)
        self.app.refresh_status()

    def auto_signin(self, reset=False):
        if self.auto_btn["text"].startswith("Cancel"):
            self.cancel_ev.set()
            return
        email = self.email.get().strip()
        if "@" not in email:
            messagebox.showerror("Email needed", "Type the Google account email first "
                                 "(the same one you'll sign in with).", parent=self)
            return
        if not find_exe("apkeep"):
            messagebox.showerror("apkeep missing", "Install it first:  brew install apkeep", parent=self)
            return
        self.cancel_ev.clear()
        self.auto_btn.config(text="Cancel sign-in")

        def set_status(s):
            try:
                self.after(0, lambda: self.auto_status.set(s))
            except Exception:          # Settings window was closed
                self.cancel_ev.set()

        def work():
            err, token = None, None
            try:
                oauth = capture_oauth_token(set_status, self.cancel_ev, reset=reset)
                if oauth:
                    set_status("Signed in. Exchanging for an AAS token…")
                    token, out = exchange_oauth_for_aas(email, oauth)
                    if not token:
                        err = ("apkeep didn't return an AAS token. Make sure the email matches the "
                               "account you signed in with.\n\n" + out.strip()[-500:])
            except Exception as e:
                err = str(e)

            def done():
                if token and not self.winfo_exists():
                    keychain_set(f"aas:{email}", token)
                    return
                self.auto_btn.config(text="Sign in with Chrome (automatic)")
                if token:
                    self._store_aas(email, token)
                    self.auto_status.set("✓ AAS token saved to Keychain. You're ready to download.")
                elif err:
                    self.auto_status.set("Failed — see message.")
                    messagebox.showerror("Sign-in failed", err, parent=self)
                else:
                    self.auto_status.set("Cancelled.")
            try:
                self.after(0, done)
            except Exception:
                if token:
                    keychain_set(f"aas:{email}", token)
        threading.Thread(target=work, daemon=True).start()

    def exchange(self):
        email, tok = self.email.get().strip(), self.oauth.get().strip()
        if not find_exe("apkeep"):
            messagebox.showerror("apkeep missing", "Install it first:  brew install apkeep", parent=self)
            return
        if not email or not tok.startswith("oauth2_4/"):
            messagebox.showerror("Missing info", "Enter your email and an OAuth token starting "
                                                 "with oauth2_4/", parent=self)
            return
        self.exchange_btn.config(state="disabled", text="Working…")

        def work():
            try:
                token, out = exchange_oauth_for_aas(email, tok)
            except Exception as e:
                token, out = None, str(e)

            def done():
                self.exchange_btn.config(state="normal", text="Get AAS token")
                if token:
                    self._store_aas(email, token)
                    messagebox.showinfo("Success", "AAS token received and saved.", parent=self)
                else:
                    messagebox.showerror("Failed", out.strip()[-600:] or
                                         "No token returned. OAuth tokens are single-use — get a fresh one.",
                                         parent=self)
            self.after(0, done)
        threading.Thread(target=work, daemon=True).start()

    def save(self):
        aas = self.aas.get().strip()
        if aas.startswith("oauth2_4/"):
            messagebox.showerror("That's the OAuth token",
                                 "The AAS token field contains the OAuth token (oauth2_4/…).\n\n"
                                 "Paste it into the box next to “Get AAS token” and click that button "
                                 "instead. The AAS token it returns starts with aas_et/.", parent=self)
            return
        if aas and not aas.startswith("aas_"):
            if not messagebox.askyesno("Unusual token", "AAS tokens normally start with aas_et/. "
                                       "Save this anyway?", parent=self):
                return
        cfg = self.app.cfg
        cfg["email"] = self.email.get().strip()
        cfg["device"] = self.device.get().split(" — ")[0].strip() or "px_9a"
        cfg["fallback_apkpure"] = self.fallback.get()
        cfg["keystore_mode"] = self.ks_mode.get()
        cfg["keystore_path"] = self.ks_path.get().strip()
        cfg["keystore_alias"] = self.ks_alias.get().strip()
        save_config(cfg)
        self.app.aas_token = self.aas.get().strip()
        self.app.ks_pass = self.ks_pass.get()
        self.app.key_pass = self.key_pass.get()
        if cfg["email"] and self.app.aas_token:
            keychain_set(f"aas:{cfg['email']}", self.app.aas_token)
        if self.app.ks_pass:
            keychain_set("keystore_pass", self.app.ks_pass)
        if self.app.key_pass:
            keychain_set("key_pass", self.app.key_pass)
        self.app.refresh_status()
        self.destroy()


class App:
    def __init__(self, root):
        ensure_dirs()
        self.root = root
        self.cfg = load_config()
        self.aas_token = keychain_get(f"aas:{self.cfg['email']}") if self.cfg["email"] else ""
        self.ks_pass = keychain_get("keystore_pass")
        self.key_pass = keychain_get("key_pass")
        self.q = queue.Queue()
        self.busy = False
        self.last_output = None

        root.title("APK Grabber")
        root.geometry("760x560")
        root.minsize(620, 440)

        main = ttk.Frame(root, padding=14)
        main.pack(fill="both", expand=True)
        main.columnconfigure(1, weight=1)

        ttk.Label(main, text="Play Store link or package name").grid(row=0, column=0, columnspan=4, sticky="w")
        self.link = tk.StringVar()
        entry = ttk.Entry(main, textvariable=self.link, font=("", 14))
        entry.grid(row=1, column=0, columnspan=3, sticky="we", pady=(4, 10))
        entry.bind("<Return>", lambda e: self.start())
        entry.focus_set()
        ttk.Button(main, text="Paste", command=self.paste).grid(row=1, column=3, padx=(6, 0), pady=(4, 10))

        ttk.Label(main, text="Source").grid(row=2, column=0, sticky="w")
        self.source = tk.StringVar(value=self.cfg["source"])
        ttk.Combobox(main, textvariable=self.source, values=SOURCES, state="readonly", width=16
                     ).grid(row=2, column=1, sticky="w", pady=3)

        ttk.Label(main, text="Output").grid(row=3, column=0, sticky="w")
        self.fmt = tk.StringVar(value=self.cfg["format"])
        ttk.Combobox(main, textvariable=self.fmt, values=FORMATS, state="readonly", width=38
                     ).grid(row=3, column=1, sticky="w", pady=3)

        ttk.Label(main, text="Save to").grid(row=4, column=0, sticky="w")
        self.outdir = tk.StringVar(value=self.cfg["outdir"])
        ttk.Entry(main, textvariable=self.outdir).grid(row=4, column=1, columnspan=2, sticky="we", pady=3)
        ttk.Button(main, text="Choose…", command=self.pick_out).grid(row=4, column=3, padx=(6, 0))

        btns = ttk.Frame(main)
        btns.grid(row=5, column=0, columnspan=4, sticky="we", pady=(12, 6))
        self.go_btn = ttk.Button(btns, text="⬇  Download", command=self.start)
        self.go_btn.pack(side="left")
        self.reveal_btn = ttk.Button(btns, text="Show in Finder", command=self.reveal, state="disabled")
        self.reveal_btn.pack(side="left", padx=6)
        ttk.Button(btns, text="Settings…", command=lambda: SettingsWindow(self)).pack(side="right")
        self.status = ttk.Label(btns, text="")
        self.status.pack(side="right", padx=10)

        self.progress = ttk.Progressbar(main, mode="indeterminate")
        self.progress.grid(row=6, column=0, columnspan=4, sticky="we", pady=(0, 6))

        logf = ttk.Frame(main)
        logf.grid(row=7, column=0, columnspan=4, sticky="nsew")
        main.rowconfigure(7, weight=1)
        self.log_text = tk.Text(logf, height=14, font=("Menlo", 11), wrap="word", state="disabled",
                                relief="flat", padx=8, pady=6)
        sb = ttk.Scrollbar(logf, command=self.log_text.yview)
        self.log_text.configure(yscrollcommand=sb.set)
        self.log_text.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")

        self.refresh_status()
        self.root.after(100, self.poll)

    # ---- ui helpers
    def refresh_status(self):
        if self.cfg["email"] and self.aas_token:
            self.status.config(text=f"Google: {self.cfg['email']}", foreground="#15803d")
        else:
            self.status.config(text="Google account not set", foreground="#b45309")

    def paste(self):
        try:
            self.link.set(self.root.clipboard_get().strip())
        except tk.TclError:
            pass

    def pick_out(self):
        d = filedialog.askdirectory(initialdir=self.outdir.get())
        if d:
            self.outdir.set(d)

    def reveal(self):
        if self.last_output and Path(self.last_output).exists():
            subprocess.run(["open", "-R", str(self.last_output)])

    def log(self, msg):
        self.q.put(("log", msg))

    def poll(self):
        try:
            while True:
                kind, val = self.q.get_nowait()
                if kind == "log":
                    self.log_text.configure(state="normal")
                    self.log_text.insert("end", val + "\n")
                    self.log_text.see("end")
                    self.log_text.configure(state="disabled")
                elif kind == "done":
                    self.finish(val)
        except queue.Empty:
            pass
        self.root.after(100, self.poll)

    # ---- job control
    def start(self):
        if self.busy:
            return
        pkg = parse_package(self.link.get())
        if not pkg:
            messagebox.showerror("Invalid link", "Paste a link like\nhttps://play.google.com/store/apps/"
                                                 "details?id=com.example.app\nor just the package name.")
            return
        self.cfg.update(source=self.source.get(), format=self.fmt.get(), outdir=self.outdir.get())
        save_config(self.cfg)
        if self.cfg["source"] == "Google Play" and not (self.cfg["email"] and self.aas_token):
            if messagebox.askyesno("Google account needed",
                                   "Google Play needs a Google account + AAS token.\n\n"
                                   "Open Settings now? (Or choose APKPure as the source.)"):
                SettingsWindow(self)
            return

        self.busy = True
        self.go_btn.config(state="disabled")
        self.reveal_btn.config(state="disabled")
        self.progress.start(12)
        self.log(f"\n━━━ {pkg} • {self.cfg['source']} • {self.cfg['format']} ━━━")
        pipe = Pipeline(dict(self.cfg), self.log, self.aas_token, self.ks_pass, self.key_pass)

        def work():
            try:
                out = pipe.execute(pkg)
                size = human_size(out.stat().st_size) if out.is_file() else "folder"
                self.log(f"Size: {size}")
                self.q.put(("done", out))
            except PipelineError as e:
                self.log(f"❌ {e}")
                self.q.put(("done", None))
            except Exception as e:  # noqa
                self.log(f"❌ Unexpected error: {e!r}")
                self.q.put(("done", None))

        threading.Thread(target=work, daemon=True).start()

    def finish(self, out):
        self.busy = False
        self.progress.stop()
        self.go_btn.config(state="normal")
        if out:
            self.last_output = out
            self.reveal_btn.config(state="normal")


def main():
    root = tk.Tk()
    try:
        ttk.Style().theme_use("aqua")
    except tk.TclError:
        pass
    App(root)
    root.mainloop()


if __name__ == "__main__":
    main()
