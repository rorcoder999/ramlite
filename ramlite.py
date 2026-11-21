"""RamLite - keeps the laptop's RAM usage low.

Tray app. The tray icon shows RAM use in % (green / amber / red).
- Auto-clean: when RAM use passes the threshold, trims the working sets of
  idle background apps (never the window you are using).
- Clean now: trims every background app at once.
- Purge cache (admin): empties the standby list (file cache).
- Apps tab: which apps hold the most RAM; trim or end them.
- Leftovers tab: orphaned dev processes (node, python, conhost, ...) whose
  parent has already exited - usually safe to end, and real RAM back.
"""
from __future__ import annotations

import ctypes
import ctypes.wintypes as wt
import json
import os
import queue
import struct
import sys
import threading
import time
import winreg
from typing import NamedTuple

import psutil
import tkinter as tk
from tkinter import font as tkfont
from tkinter import messagebox, ttk

import pystray
from PIL import Image, ImageDraw, ImageFont

APP = "RamLite"
FROZEN = getattr(sys, "frozen", False)  # running as the PyInstaller .exe
if FROZEN:  # keep settings out of the temp unpack dir / wherever the exe was saved
    HERE = os.path.join(os.environ.get("LOCALAPPDATA", os.path.expanduser("~")), APP)
    os.makedirs(HERE, exist_ok=True)
else:
    HERE = os.path.dirname(os.path.abspath(__file__))
CFG_PATH = os.path.join(HERE, "config.json")
LOG_PATH = os.path.join(HERE, "ramlite.log")
RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"

DEFAULTS = {
    "auto_clean": True,
    "threshold": 80,          # % RAM in use that triggers an auto-clean
    "check_every_s": 10,
    "cooldown_s": 120,        # min gap between two auto-cleans
    "idle_only": True,        # auto-clean only trims apps with ~no CPU activity
    "purge_cache_in_auto": False,
    "never_trim": [
        "system", "registry", "memory compression", "memcompression", "smss.exe",
        "csrss.exe", "wininit.exe", "winlogon.exe", "services.exe", "lsass.exe",
        "dwm.exe", "audiodg.exe", "fontdrvhost.exe",
    ],
    "leftover_names": [
        "node.exe", "python.exe", "pythonw.exe", "conhost.exe", "cmd.exe",
        "powershell.exe", "pwsh.exe", "bash.exe", "java.exe", "javaw.exe",
        "dotnet.exe", "adb.exe", "git.exe", "uv.exe", "deno.exe", "bun.exe",
    ],
}

# --------------------------------------------------------------------------- Win32
k32 = ctypes.WinDLL("kernel32", use_last_error=True)
psapi = ctypes.WinDLL("psapi", use_last_error=True)
adv = ctypes.WinDLL("advapi32", use_last_error=True)
user32 = ctypes.WinDLL("user32", use_last_error=True)
shell32 = ctypes.WinDLL("shell32", use_last_error=True)
ntdll = ctypes.WinDLL("ntdll")

k32.OpenProcess.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
k32.OpenProcess.restype = wt.HANDLE
k32.CloseHandle.argtypes = [wt.HANDLE]
k32.GetCurrentProcess.restype = wt.HANDLE
k32.CreateMutexW.argtypes = [ctypes.c_void_p, wt.BOOL, wt.LPCWSTR]
k32.CreateMutexW.restype = wt.HANDLE
psapi.EmptyWorkingSet.argtypes = [wt.HANDLE]
psapi.EmptyWorkingSet.restype = wt.BOOL
user32.GetForegroundWindow.restype = wt.HWND
user32.GetWindowThreadProcessId.argtypes = [wt.HWND, ctypes.POINTER(wt.DWORD)]
ntdll.NtSetSystemInformation.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_ulong]
ntdll.NtSetSystemInformation.restype = ctypes.c_long


class LUID(ctypes.Structure):
    _fields_ = [("LowPart", wt.DWORD), ("HighPart", wt.LONG)]


class LUID_AND_ATTRIBUTES(ctypes.Structure):
    _fields_ = [("Luid", LUID), ("Attributes", wt.DWORD)]


class TOKEN_PRIVILEGES(ctypes.Structure):
    _fields_ = [("PrivilegeCount", wt.DWORD), ("Privileges", LUID_AND_ATTRIBUTES * 1)]


adv.OpenProcessToken.argtypes = [wt.HANDLE, wt.DWORD, ctypes.POINTER(wt.HANDLE)]
adv.LookupPrivilegeValueW.argtypes = [wt.LPCWSTR, wt.LPCWSTR, ctypes.POINTER(LUID)]
adv.AdjustTokenPrivileges.argtypes = [wt.HANDLE, wt.BOOL, ctypes.POINTER(TOKEN_PRIVILEGES),
                                      wt.DWORD, ctypes.c_void_p, ctypes.c_void_p]

PROCESS_SET_QUOTA = 0x0100
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
SYSTEM_MEMORY_LIST_INFORMATION = 80
MEMORY_PURGE_STANDBY_LIST = 4


def is_admin() -> bool:
    try:
        return bool(shell32.IsUserAnAdmin())
    except Exception:
        return False


def enable_privilege(name: str) -> bool:
    tok = wt.HANDLE()
    if not adv.OpenProcessToken(k32.GetCurrentProcess(), 0x0020 | 0x0008, ctypes.byref(tok)):
        return False
    try:
        luid = LUID()
        if not adv.LookupPrivilegeValueW(None, name, ctypes.byref(luid)):
            return False
        tp = TOKEN_PRIVILEGES(1, (LUID_AND_ATTRIBUTES * 1)(LUID_AND_ATTRIBUTES(luid, 2)))
        ctypes.set_last_error(0)
        adv.AdjustTokenPrivileges(tok, False, ctypes.byref(tp), 0, None, None)
        return ctypes.get_last_error() == 0
    finally:
        k32.CloseHandle(tok)


def trim_pid(pid: int) -> bool:
    h = k32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SET_QUOTA, False, pid)
    if not h:
        return False
    try:
        return bool(psapi.EmptyWorkingSet(h))
    finally:
        k32.CloseHandle(h)


def trim_self() -> None:
    psapi.EmptyWorkingSet(k32.GetCurrentProcess())


def purge_standby() -> bool:
    if not enable_privilege("SeProfileSingleProcessPrivilege"):
        return False
    cmd = ctypes.c_int(MEMORY_PURGE_STANDBY_LIST)
    return ntdll.NtSetSystemInformation(SYSTEM_MEMORY_LIST_INFORMATION,
                                        ctypes.byref(cmd), ctypes.sizeof(cmd)) == 0


ntdll.NtQuerySystemInformation.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_ulong,
                                           ctypes.POINTER(ctypes.c_ulong)]
ntdll.NtQuerySystemInformation.restype = ctypes.c_long
STATUS_INFO_LENGTH_MISMATCH = -1073741820  # 0xC0000004


class Proc(NamedTuple):
    pid: int
    ppid: int
    name: str
    ws: int        # working set, bytes
    cpu: int       # user + kernel time, 100 ns units
    create: int    # FILETIME, 100 ns units


_snap_size = 1 << 20


def snapshot() -> list[Proc]:
    """All processes in ONE kernel call (SystemProcessInformation).
    ~100x cheaper than iterating with psutil, which opens every process."""
    global _snap_size
    while True:
        buf = ctypes.create_string_buffer(_snap_size)
        need = ctypes.c_ulong(0)
        st = ntdll.NtQuerySystemInformation(5, buf, _snap_size, ctypes.byref(need))
        if st == STATUS_INFO_LENGTH_MISMATCH:
            _snap_size = max(_snap_size * 2, need.value + 65536)
            continue
        if st != 0:
            raise OSError(f"NtQuerySystemInformation failed: {st:#x}")
        break
    out: list[Proc] = []
    off = 0
    while True:
        nxt = struct.unpack_from("<I", buf, off)[0]
        create, user, kern = struct.unpack_from("<qqq", buf, off + 32)
        nlen, _mx, nptr = struct.unpack_from("<HH4xQ", buf, off + 56)
        pid, ppid = struct.unpack_from("<QQ", buf, off + 80)
        ws = struct.unpack_from("<Q", buf, off + 144)[0]
        if nptr and nlen:
            name = ctypes.wstring_at(nptr, nlen // 2)
        else:
            name = "System Idle Process" if pid == 0 else "?"
        out.append(Proc(pid, ppid, name, ws, user + kern, create))
        if not nxt:
            break
        off += nxt
    return out


def foreground_pid() -> int:
    hwnd = user32.GetForegroundWindow()
    pid = wt.DWORD(0)
    if hwnd:
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
    return pid.value


# --------------------------------------------------------------------------- helpers
def load_cfg() -> dict:
    cfg = json.loads(json.dumps(DEFAULTS))
    try:
        with open(CFG_PATH, encoding="utf-8") as f:
            cfg.update(json.load(f))
    except (OSError, ValueError):
        pass
    return cfg


def save_cfg(cfg: dict) -> None:
    try:
        with open(CFG_PATH, "w", encoding="utf-8") as f:
            json.dump(cfg, f, indent=2)
    except OSError:
        pass


def log(msg: str) -> None:
    try:
        if os.path.exists(LOG_PATH) and os.path.getsize(LOG_PATH) > 256_000:
            os.replace(LOG_PATH, LOG_PATH + ".old")
        with open(LOG_PATH, "a", encoding="utf-8") as f:
            f.write(time.strftime("%Y-%m-%d %H:%M:%S ") + msg + "\n")
    except OSError:
        pass


def gb(b: float) -> str:
    return f"{b / 2**30:.1f} GB"


def mb(b: float) -> str:
    return f"{b / 2**20:,.0f} MB"


def pythonw() -> str:
    p = os.path.join(os.path.dirname(sys.executable), "pythonw.exe")
    return p if os.path.exists(p) else sys.executable


def launch_parts() -> tuple[str, str]:
    """(program, args) that start this app again - the .exe itself when frozen."""
    if FROZEN:
        return sys.executable, ""
    return pythonw(), f'"{os.path.abspath(__file__)}"'


def startup_enabled() -> bool:
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY) as k:
            winreg.QueryValueEx(k, APP)
            return True
    except OSError:
        return False


def set_startup(on: bool) -> None:
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY, 0, winreg.KEY_SET_VALUE) as k:
        if on:
            winreg.SetValueEx(k, APP, 0, winreg.REG_SZ,
                              f'"{launch_parts()[0]}" {launch_parts()[1]} --tray'.replace("  ", " "))
        else:
            try:
                winreg.DeleteValue(k, APP)
            except OSError:
                pass


# --------------------------------------------------------------------------- cleaner
class Cleaner:
    """Does the actual work. All methods are safe to call from worker threads."""

    def __init__(self, cfg: dict):
        self.cfg = cfg
        self.lock = threading.Lock()
        self.prev_cpu: dict[int, float] = {}
        self.idle: set[int] = set()
        self.last_auto = 0.0
        self.me = os.getpid()

    def sample_idle(self) -> None:
        """Mark processes that used < 0.2 s CPU since the last sample as idle."""
        now: dict[int, int] = {}
        idle: set[int] = set()
        for p in snapshot():
            now[p.pid] = p.cpu
            prev = self.prev_cpu.get(p.pid)
            if prev is not None and p.cpu - prev < 2_000_000:  # 0.2 s in 100 ns units
                idle.add(p.pid)
        self.prev_cpu, self.idle = now, idle

    def clean(self, idle_only: bool, purge: bool) -> dict:
        with self.lock:
            before = psutil.virtual_memory().used
            skip = {n.lower() for n in self.cfg["never_trim"]}
            fg = foreground_pid()
            trimmed = 0
            for p in snapshot():
                if p.pid in (0, 4, self.me, fg) or p.name.lower() in skip:
                    continue
                if idle_only and p.pid not in self.idle:
                    continue
                if trim_pid(p.pid):
                    trimmed += 1
            purged = purge_standby() if purge and is_admin() else False
            trim_self()
            time.sleep(0.8)  # let the memory manager settle before measuring
            after = psutil.virtual_memory().used
            res = {"trimmed": trimmed, "freed": max(0, before - after), "purged": purged}
            log(f"clean idle_only={idle_only} purge={purge}: trimmed {trimmed}, "
                f"freed {mb(res['freed'])}, purged={purged}")
            return res

    def apps(self) -> list[tuple[str, int, int]]:
        """(name, process count, working set bytes) grouped by exe name, biggest first."""
        groups: dict[str, list[int]] = {}
        for p in snapshot():
            if p.pid in (0, 4):
                continue
            g = groups.setdefault(p.name, [0, 0])
            g[0] += 1
            g[1] += p.ws
        rows = [(n, c, b) for n, (c, b) in groups.items()]
        rows.sort(key=lambda r: r[2], reverse=True)
        return rows

    def leftovers(self) -> list[dict]:
        """Dev/tool processes whose parent has exited (orphans)."""
        names = {n.lower() for n in self.cfg["leftover_names"]}
        procs = {p.pid: p for p in snapshot()}
        out = []
        now_ft = time.time() * 1e7 + 116444736000000000  # unix time -> FILETIME
        for pid, p in procs.items():
            if p.name.lower() not in names or pid == self.me:
                continue
            parent = procs.get(p.ppid)
            # Parent gone, or the PID was reused by a newer process.
            if parent is not None and parent.create <= p.create:
                continue
            try:  # only orphans pay for the (slow) command-line read
                cmd = " ".join(psutil.Process(pid).cmdline())
            except (psutil.Error, OSError):
                cmd = ""
            out.append({"pid": pid, "name": p.name, "rss": p.ws,
                        "age_h": (now_ft - p.create) / 3.6e10, "cmd": cmd})
        out.sort(key=lambda r: r["rss"], reverse=True)
        return out

# --------------------------------------------------------------------------- tray icon
def _font(size: int):
    for f in ("segoeuib.ttf", "arialbd.ttf"):
        try:
            return ImageFont.truetype(f, size)
        except OSError:
            continue
    return ImageFont.load_default()


FONT = _font(38)


def make_icon(pct: float) -> Image.Image:
    color = (46, 160, 67) if pct < 70 else (219, 140, 20) if pct < 85 else (215, 48, 48)
    img = Image.new("RGBA", (64, 64), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    d.rounded_rectangle((0, 0, 63, 63), radius=12, fill=color)
    txt = str(min(99, int(round(pct))))
    box = d.textbbox((0, 0), txt, font=FONT)
    w, h = box[2] - box[0], box[3] - box[1]
    d.text(((64 - w) / 2 - box[0], (64 - h) / 2 - box[1]), txt, font=FONT, fill="white")
    return img


# --------------------------------------------------------------------------- GUI
class App:
    def __init__(self, start_hidden: bool):
        self.cfg = load_cfg()
        self.cleaner = Cleaner(self.cfg)
        self.q: queue.Queue = queue.Queue()
        self.busy = False

        self.root = tk.Tk()
        self.root.title(f"{APP} - RAM saver")
        self.root.geometry("680x560")
        self.root.minsize(560, 460)
        self.root.protocol("WM_DELETE_WINDOW", self.hide)
        self._build()

        self.icon = pystray.Icon(APP, make_icon(psutil.virtual_memory().percent), APP, menu=pystray.Menu(
            pystray.MenuItem("Open", lambda: self.q.put(("show",)), default=True),
            pystray.MenuItem("Clean now", lambda: self.q.put(("clean", False, False))),
            pystray.MenuItem("Auto-clean", lambda: self.q.put(("toggle_auto",)),
                             checked=lambda _i: self.cfg["auto_clean"]),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem("Quit", lambda: self.q.put(("quit",))),
        ))
        threading.Thread(target=self.icon.run, daemon=True).start()
        threading.Thread(target=self._monitor, daemon=True).start()

        if start_hidden:
            self.root.withdraw()
        self.root.after(200, self._poll)
        self.root.after(300, self._refresh_lists)

    # ---------------------------------------------------------------- layout
    def _build(self) -> None:
        r = self.root
        style = ttk.Style(r)
        if "vista" in style.theme_names():
            style.theme_use("vista")
        style.configure("Big.TLabel", font=("Segoe UI Semibold", 16))
        style.configure("Dim.TLabel", foreground="#666")
        # Rows sized from the real font height, so text isn't clipped on 125-200 % scaling.
        line = tkfont.nametofont("TkDefaultFont").metrics("linespace")
        style.configure("Treeview", rowheight=int(line * 1.45))

        top = ttk.Frame(r, padding=(12, 10, 12, 4))
        top.pack(fill="x")
        self.lbl_ram = ttk.Label(top, text="RAM", style="Big.TLabel")
        self.lbl_ram.pack(anchor="w")
        self.bar = ttk.Progressbar(top, maximum=100)
        self.bar.pack(fill="x", pady=(4, 2))
        self.lbl_detail = ttk.Label(top, text="", style="Dim.TLabel")
        self.lbl_detail.pack(anchor="w")

        btns = ttk.Frame(r, padding=(12, 6))
        btns.pack(fill="x")
        self.btn_clean = ttk.Button(btns, text="Clean now", command=lambda: self.start_clean(False, False))
        self.btn_clean.pack(side="left")
        if is_admin():
            self.btn_purge = ttk.Button(btns, text="Clean + purge cache",
                                        command=lambda: self.start_clean(False, True))
        else:
            self.btn_purge = ttk.Button(btns, text="Restart as admin (cache purge)",
                                        command=self.relaunch_admin)
        self.btn_purge.pack(side="left", padx=6)
        self.lbl_status = ttk.Label(r, text="Ready", style="Dim.TLabel", padding=(12, 0))
        self.lbl_status.pack(anchor="w")

        nb = ttk.Notebook(r)
        nb.pack(fill="both", expand=True, padx=12, pady=(4, 12))

        # Apps tab
        f_apps = ttk.Frame(nb, padding=6)
        nb.add(f_apps, text="Apps")
        self.tv_apps = ttk.Treeview(f_apps, columns=("n", "ram"), show="tree headings", height=12)
        self.tv_apps.heading("#0", text="App")
        self.tv_apps.heading("n", text="Processes")
        self.tv_apps.heading("ram", text="RAM")
        self.tv_apps.column("#0", width=300)
        self.tv_apps.column("n", width=90, anchor="e")
        self.tv_apps.column("ram", width=120, anchor="e")
        self.tv_apps.pack(fill="both", expand=True)
        fa = ttk.Frame(f_apps)
        fa.pack(fill="x", pady=(6, 0))
        ttk.Button(fa, text="Trim selected", command=self.trim_selected).pack(side="left")
        ttk.Button(fa, text="End app...", command=self.end_selected_app).pack(side="left", padx=6)
        ttk.Label(fa, text="Trim: free its idle RAM.  End: close it.",
                  style="Dim.TLabel").pack(side="left", padx=6)

        # Leftovers tab
        f_left = ttk.Frame(nb, padding=6)
        nb.add(f_left, text="Leftovers")
        ttk.Label(f_left, text="Tool processes whose parent already exited (orphans). "
                               "Usually forgotten dev servers or scripts.",
                  style="Dim.TLabel", wraplength=600).pack(anchor="w", pady=(0, 4))
        self.tv_left = ttk.Treeview(f_left, columns=("pid", "ram", "age", "cmd"), show="headings",
                                    selectmode="extended", height=10)
        for c, t, w, a in (("pid", "PID", 70, "e"), ("ram", "RAM", 90, "e"),
                           ("age", "Age", 70, "e"), ("cmd", "Command", 380, "w")):
            self.tv_left.heading(c, text=t)
            self.tv_left.column(c, width=w, anchor=a)
        self.tv_left.pack(fill="both", expand=True)
        fl = ttk.Frame(f_left)
        fl.pack(fill="x", pady=(6, 0))
        ttk.Button(fl, text="End selected...", command=self.end_leftovers).pack(side="left")
        self.lbl_left = ttk.Label(fl, text="", style="Dim.TLabel")
        self.lbl_left.pack(side="left", padx=8)

        # Settings tab
        f_set = ttk.Frame(nb, padding=10)
        nb.add(f_set, text="Settings")
        self.v_auto = tk.BooleanVar(value=self.cfg["auto_clean"])
        self.v_idle = tk.BooleanVar(value=self.cfg["idle_only"])
        self.v_purge = tk.BooleanVar(value=self.cfg["purge_cache_in_auto"])
        self.v_thr = tk.IntVar(value=self.cfg["threshold"])
        self.v_start = tk.BooleanVar(value=startup_enabled())
        ttk.Checkbutton(f_set, text="Auto-clean when RAM use goes above the threshold",
                        variable=self.v_auto, command=self._save_settings).pack(anchor="w")
        row = ttk.Frame(f_set)
        row.pack(fill="x", pady=6, padx=22)
        ttk.Label(row, text="Threshold:").pack(side="left")
        self.lbl_thr = ttk.Label(row, text=f"{self.v_thr.get()} %", width=6)
        ttk.Scale(row, from_=50, to=95, variable=self.v_thr, length=260,
                  command=lambda _v: self._thr_changed()).pack(side="left", padx=6)
        self.lbl_thr.pack(side="left")
        ttk.Checkbutton(f_set, text="Auto-clean only trims idle apps (recommended - avoids slowing busy ones)",
                        variable=self.v_idle, command=self._save_settings).pack(anchor="w", padx=22)
        cb = ttk.Checkbutton(f_set, text="Also purge the file cache during auto-clean (admin only, not recommended)",
                             variable=self.v_purge, command=self._save_settings)
        cb.pack(anchor="w", padx=22, pady=(4, 0))
        if not is_admin():
            cb.state(["disabled"])
        ttk.Separator(f_set).pack(fill="x", pady=10)
        ttk.Checkbutton(f_set, text="Start RamLite with Windows (in the tray)",
                        variable=self.v_start, command=self._toggle_startup).pack(anchor="w")
        ttk.Label(f_set, style="Dim.TLabel", wraplength=600, justify="left", text=(
            "\nHow it works: 'Trim' asks Windows to move an app's idle pages out of RAM "
            "(into the compressed store / page file). The app keeps running and pulls pages "
            "back when it needs them. The window you are using is never trimmed. "
            "For the biggest savings, end apps and leftovers you don't need - trimming "
            "can't shrink memory an app is actively using.\n\n"
            f"Settings file: {CFG_PATH}")).pack(anchor="w")

    # ---------------------------------------------------------------- settings
    def _thr_changed(self) -> None:
        v = int(round(self.v_thr.get() / 5) * 5)
        self.lbl_thr.config(text=f"{v} %")
        if v != self.cfg["threshold"]:
            self.cfg["threshold"] = v
            save_cfg(self.cfg)

    def _save_settings(self) -> None:
        self.cfg["auto_clean"] = self.v_auto.get()
        self.cfg["idle_only"] = self.v_idle.get()
        self.cfg["purge_cache_in_auto"] = self.v_purge.get()
        save_cfg(self.cfg)
        self.icon.update_menu()

    def _toggle_startup(self) -> None:
        try:
            set_startup(self.v_start.get())
        except OSError as e:
            messagebox.showerror(APP, f"Could not change startup setting:\n{e}")
            self.v_start.set(startup_enabled())

    def relaunch_admin(self) -> None:
        prog, args = launch_parts()
        self.release_single_instance()
        rc = shell32.ShellExecuteW(None, "runas", prog, args, None, 1)
        if rc > 32:
            self.quit()

    # ---------------------------------------------------------------- background
    def _monitor(self) -> None:
        while True:
            try:
                vm = psutil.virtual_memory()
                self.q.put(("ram", vm))
                self.icon.icon = make_icon(vm.percent)
                self.icon.title = f"{APP}: RAM {vm.percent:.0f}% ({gb(vm.used)} / {gb(vm.total)})"
                self.cleaner.sample_idle()
                if (self.cfg["auto_clean"] and vm.percent >= self.cfg["threshold"]
                        and time.time() - self.cleaner.last_auto >= self.cfg["cooldown_s"]
                        and not self.busy
                        # idle-only needs one earlier CPU sample to know who is idle
                        and (self.cleaner.idle or not self.cfg["idle_only"])):
                    self.cleaner.last_auto = time.time()
                    res = self.cleaner.clean(self.cfg["idle_only"], self.cfg["purge_cache_in_auto"])
                    self.q.put(("cleaned", res, True))
                if not self.root_visible:
                    trim_self()
            except Exception as e:  # keep the monitor alive no matter what
                log(f"monitor error: {e!r}")
            time.sleep(max(3, int(self.cfg["check_every_s"])))

    root_visible = True

    def _bg(self, fn, tag: str) -> None:
        def run():
            try:
                self.q.put((tag, fn()))
            except Exception as e:
                log(f"{tag} error: {e!r}")
                self.q.put((tag, None))
        threading.Thread(target=run, daemon=True).start()

    def _poll(self) -> None:
        try:
            while True:
                self._handle(self.q.get_nowait())
        except queue.Empty:
            pass
        self.root.after(200, self._poll)

    def _handle(self, msg: tuple) -> None:
        kind = msg[0]
        if kind == "ram":
            vm = msg[1]
            self.lbl_ram.config(text=f"RAM in use: {gb(vm.used)} of {gb(vm.total)}  ({vm.percent:.0f}%)")
            self.bar["value"] = vm.percent
            sw = psutil.swap_memory()
            auto = f"auto-clean at {self.cfg['threshold']}%" if self.cfg["auto_clean"] else "auto-clean off"
            self.lbl_detail.config(text=f"Available {gb(vm.available)}  ·  Page file in use {gb(sw.used)}  ·  {auto}")
        elif kind == "cleaned":
            res, auto = msg[1], msg[2]
            self.busy = False
            self.btn_clean.state(["!disabled"])
            if res is None:
                self.lbl_status.config(text="Clean failed - see ramlite.log")
                return
            extra = " + cache purged" if res["purged"] else ""
            txt = (f"{'Auto' if auto else 'Cleaned'} {time.strftime('%H:%M')}: freed {mb(res['freed'])} "
                   f"({res['trimmed']} apps trimmed{extra})")
            self.lbl_status.config(text=txt)
            if not auto and not self.root_visible:
                self.icon.notify(txt, APP)
        elif kind == "apps" and msg[1] is not None:
            self._fill_apps(msg[1])
        elif kind == "leftovers" and msg[1] is not None:
            self._fill_leftovers(msg[1])
        elif kind == "show":
            self.show()
        elif kind == "clean":
            self.start_clean(msg[1], msg[2])
        elif kind == "toggle_auto":
            self.v_auto.set(not self.cfg["auto_clean"])
            self._save_settings()
        elif kind == "quit":
            self.quit()

    def _refresh_lists(self) -> None:
        if self.root_visible:
            self._bg(self.cleaner.apps, "apps")
            self._bg(self.cleaner.leftovers, "leftovers")
        self.root.after(4000, self._refresh_lists)

    # ---------------------------------------------------------------- tables
    def _fill_apps(self, rows) -> None:
        sel = {self.tv_apps.item(i, "text") for i in self.tv_apps.selection()}
        self.tv_apps.delete(*self.tv_apps.get_children())
        for name, count, rss in rows[:60]:
            iid = self.tv_apps.insert("", "end", text=name, values=(count, mb(rss)))
            if name in sel:
                self.tv_apps.selection_add(iid)

    def _fill_leftovers(self, rows) -> None:
        sel = set(self.tv_left.selection())
        self.tv_left.delete(*self.tv_left.get_children())
        total = 0
        for r in rows:
            total += r["rss"]
            age = f"{r['age_h']:.1f} h" if r["age_h"] < 48 else f"{r['age_h'] / 24:.0f} d"
            iid = str(r["pid"])
            self.tv_left.insert("", "end", iid=iid, values=(r["pid"], mb(r["rss"]), age, r["cmd"][:300] or r["name"]))
            if iid in sel:
                self.tv_left.selection_add(iid)
        self.lbl_left.config(text=f"{len(rows)} leftovers using {mb(total)}" if rows else "No leftovers found")

    def _selected_app_names(self) -> list[str]:
        return [self.tv_apps.item(i, "text") for i in self.tv_apps.selection()]

    def trim_selected(self) -> None:
        names = {n.lower() for n in self._selected_app_names()}
        if not names:
            return

        def work():
            before = psutil.virtual_memory().used
            n = sum(trim_pid(p.pid) for p in snapshot() if p.name.lower() in names)
            time.sleep(0.8)
            return {"trimmed": n, "freed": max(0, before - psutil.virtual_memory().used), "purged": False}
        self.busy = True
        self.btn_clean.state(["disabled"])
        threading.Thread(target=lambda: self.q.put(("cleaned", work(), False)), daemon=True).start()

    def end_selected_app(self) -> None:
        names = self._selected_app_names()
        if not names:
            return
        if not messagebox.askyesno(APP, "Close these apps completely?\n\n  " + "\n  ".join(names) +
                                   "\n\nAny unsaved work in them will be lost.", icon="warning"):
            return
        low = {n.lower() for n in names}
        procs = []
        for p in snapshot():
            if p.name.lower() in low:
                try:
                    procs.append(psutil.Process(p.pid))
                except psutil.Error:
                    pass
        self._kill(procs)

    def end_leftovers(self) -> None:
        pids = [int(i) for i in self.tv_left.selection()]
        if not pids:
            return
        if not messagebox.askyesno(APP, f"End {len(pids)} leftover process(es)?", icon="warning"):
            return
        procs = []
        for pid in pids:
            try:
                procs.append(psutil.Process(pid))
            except psutil.NoSuchProcess:
                pass
        self._kill(procs)

    def _kill(self, procs) -> None:
        procs = [p for p in procs if p.pid not in (0, 4, os.getpid())]
        failed = 0
        for p in procs:
            try:
                p.terminate()
            except psutil.NoSuchProcess:
                pass
            except psutil.AccessDenied:
                failed += 1
        log(f"ended {len(procs) - failed} processes ({failed} denied)")
        self.lbl_status.config(text=f"Ended {len(procs) - failed} process(es)"
                                    + (f", {failed} need admin" if failed else ""))
        self.root.after(1200, lambda: (self._bg(self.cleaner.apps, "apps"),
                                       self._bg(self.cleaner.leftovers, "leftovers")))

    # ---------------------------------------------------------------- actions
    def start_clean(self, idle_only: bool, purge: bool) -> None:
        if self.busy:
            return
        self.busy = True
        self.btn_clean.state(["disabled"])
        self.lbl_status.config(text="Cleaning...")

        def run():
            try:
                res = self.cleaner.clean(idle_only, purge)
            except Exception as e:
                log(f"clean error: {e!r}")
                res = None
            self.q.put(("cleaned", res, False))
        threading.Thread(target=run, daemon=True).start()

    def show(self) -> None:
        self.root_visible = True
        self.root.deiconify()
        self.root.lift()
        self.root.focus_force()
        self._bg(self.cleaner.apps, "apps")
        self._bg(self.cleaner.leftovers, "leftovers")

    def hide(self) -> None:
        self.root_visible = False
        self.root.withdraw()
        trim_self()

    def release_single_instance(self) -> None:
        global _MUTEX
        if _MUTEX:
            k32.CloseHandle(_MUTEX)
            _MUTEX = None

    def quit(self) -> None:
        try:
            self.icon.stop()
        except Exception:
            pass
        self.root.destroy()

    def run(self) -> None:
        self.root_visible = self.root.state() != "withdrawn"
        self.root.mainloop()


_MUTEX = None


def set_dpi_aware() -> None:
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(2)  # per-monitor: crisp text on scaled displays
    except Exception:
        try:
            user32.SetProcessDPIAware()
        except Exception:
            pass


def main() -> None:
    set_dpi_aware()
    global _MUTEX
    ctypes.set_last_error(0)
    _MUTEX = k32.CreateMutexW(None, False, "Local\\RamLite_single_instance")
    if ctypes.get_last_error() == 183 and "--second-instance" not in sys.argv:  # ERROR_ALREADY_EXISTS
        user32.MessageBoxW(None, "RamLite is already running - look for its icon in the tray "
                                 "(click the ^ arrow near the clock).", APP, 0x40)
        return
    App(start_hidden="--tray" in sys.argv).run()


if __name__ == "__main__":
    main()
