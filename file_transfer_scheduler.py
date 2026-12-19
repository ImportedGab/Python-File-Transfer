"""
Scheduled File Transfer  (v1.3)
===============================
Copy or Move files/folders from a source folder to a destination folder,
either right now or at a scheduled date and time — with optional 7z AES-256
compression & encryption and a built-in Restore tab.

- Transfer methods : Copy or Move (protected 7z AES-256 archive or plain files)
- Run options      : Run Now, or Schedule (date + time, optionally repeating)
- Restore          : Decrypt, extract, and verify 7z archives
- Audit log        : audit_log.csv     - saved in the SAME folder as this program/.exe
- Audit report     : audit_report.html - formatted, printable report (Audit Log tab > Export Report)
- Settings         : settings.json     - same folder (remembers folders/options and any pending schedule)

Statuses used everywhere (CSV, app, report):
    OK (#70ad3e)   FAILED (#8f3232)   SKIPPED (amber)   STOPPED (grey)

Note: scheduled jobs only run while the program is open.

Build the .exe (Windows):
    pip install py7zr pyinstaller
    pyinstaller --onefile --windowed --collect-all py7zr --name FileTransferScheduler file_transfer_scheduler.py
"""

import base64
import csv
import ctypes
import getpass
import hashlib
import html
import json
import os
import platform
import queue
import re
import shutil
import subprocess
import sys
import threading
import time
import webbrowser
from datetime import datetime, timedelta
from pathlib import Path
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

try:
    import py7zr
    from py7zr.callbacks import ExtractCallback
    HAS_PY7ZR = True
except ImportError:
    py7zr = None
    ExtractCallback = object
    HAS_PY7ZR = False

APP_NAME = "Scheduled File Transfer"
APP_VERSION = "1.3"
MIN_PASSWORD_LEN = 12


def app_dir() -> str:
    """Folder where the .exe (or the .py script) lives."""
    if getattr(sys, "frozen", False):
        return os.path.dirname(sys.executable)
    return os.path.dirname(os.path.abspath(__file__))


APP_DIR = app_dir()
LOG_FILE = os.path.join(APP_DIR, "audit_log.csv")
REPORT_FILE = os.path.join(APP_DIR, "audit_report.html")
SETTINGS_FILE = os.path.join(APP_DIR, "settings.json")

# --------------------------------------------------------------------------- #
# Vocabulary (kept deliberately small and plain-English; LOG_FIELDS unchanged)
# --------------------------------------------------------------------------- #
LOG_FIELDS = ["Date", "Time", "What Happened", "Status", "Method", "Triggered By",
              "File / Folder", "From", "To", "Size", "Details", "Run #", "User", "Computer"]
BLANK = "—"  # shown where a column does not apply, so no cell is ever empty

# What Happened
EV_OPENED, EV_CLOSED = "Program opened", "Program closed"
EV_SCHED_SET, EV_SCHED_CANCEL, EV_SCHED_MISSED = "Schedule set", "Schedule cancelled", "Schedule missed"
EV_START, EV_FINISH = "Transfer started", "Transfer finished"
EV_COPY, EV_MOVE = "Copy file", "Move file"
EV_FOLDERS_REMOVED, EV_FOLDER_FAILED = "Empty folders removed", "Folder not created"
EV_ARC_CREATED = "Archive created"
EV_ARC_VERIFIED = "Archive verified"
EV_ARC_RESTORED = "Archive restored"

FILE_EVENTS = (
    EV_COPY, EV_MOVE, EV_FOLDERS_REMOVED, EV_FOLDER_FAILED,
    EV_ARC_CREATED, EV_ARC_VERIFIED, EV_ARC_RESTORED,
)

# Status
OK, FAILED, SKIPPED, STOPPED = "OK", "FAILED", "SKIPPED", "STOPPED"
PROBLEM_STATUSES = (FAILED, SKIPPED, STOPPED)
STATUS_STYLE = {   # color = badge/banner fill, text = text on that fill, tint = light row background
    OK:      {"color": "#70ad3e", "text": "#14290a", "tint": "#eef6e7", "fg": "#1c2430"},
    FAILED:  {"color": "#8f3232", "text": "#ffffff", "tint": "#f6e6e6", "fg": "#8f3232"},
    SKIPPED: {"color": "#d99a1e", "text": "#2b1d00", "tint": "#fdf4de", "fg": "#7a4a00"},
    STOPPED: {"color": "#6b7685", "text": "#ffffff", "tint": "#eceff3", "fg": "#4a5668"},
}
DEFAULT_STYLE = {"color": "#8a94a3", "text": "#ffffff", "tint": "#f3f5f8", "fg": "#1c2430"}

# Triggered By
BY_RUN_NOW, BY_SCHEDULE, BY_PROGRAM, BY_RESTORE = "Run Now", "Schedule", "Program", "Restore"

CONFLICT_CHOICES = {
    "Skip existing files": "skip",
    "Overwrite existing files": "overwrite",
    "Keep both (rename new copy)": "rename",
}
CONFLICT_WORDS = {"skip": "skip it", "overwrite": "replace it", "rename": "keep both copies"}
COMPRESSION_LEVELS = {"Fast": 1, "Normal": 5, "Maximum": 7}
REPEAT_DELTAS = {"Once": None, "Daily": timedelta(days=1), "Weekly": timedelta(days=7)}
DT_FORMAT = "%Y-%m-%d %H:%M"
NICE_DT = "%b %d, %Y at %I:%M %p"


# --------------------------------------------------------------------------- #
# Small helpers
# --------------------------------------------------------------------------- #
def fmt_size(n) -> str:
    try:
        n = float(n)
    except (TypeError, ValueError):
        return ""
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return ""


def fmt_duration(seconds: float) -> str:
    if seconds < 60:
        return f"{seconds:.1f} s"
    m, s = divmod(int(seconds), 60)
    if m < 60:
        return f"{m} min {s} s"
    h, m = divmod(m, 60)
    return f"{h} h {m} min"


def n_files(n: int) -> str:
    return f"{n} file" + ("" if n == 1 else "s")


def explain_error(e: Exception) -> str:
    """Plain-English reason first, technical detail in brackets for developers."""
    if isinstance(e, PermissionError):
        msg = "Access was denied, or the file is open in another program."
    elif isinstance(e, FileNotFoundError):
        msg = "The file or folder could not be found (it may have been moved or deleted)."
    elif isinstance(e, OSError) and getattr(e, "errno", None) == 28:
        msg = "There is not enough free space on the destination drive."
    else:
        msg = "An unexpected error occurred."
    return f"{msg} [{type(e).__name__}: {e}]"


def method_label(mode: str) -> str:
    if mode == "restore":
        return "Restore"
    return "Copy" if mode == "copy" else "Move"


def sha256_file(path: str, chunk_size: int = 1024 * 1024) -> str:
    """Stream-hash a file without loading it into memory."""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(chunk_size)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def password_strength(pw: str):
    """Return (hint_text, color_hex, is_valid_length)."""
    if not pw:
        return (f"Enter a password (minimum {MIN_PASSWORD_LEN} characters).", "#666666", False)
    if len(pw) < MIN_PASSWORD_LEN:
        need = MIN_PASSWORD_LEN - len(pw)
        return (f"Too short — add {need} more character{'s' if need != 1 else ''} "
                f"(minimum {MIN_PASSWORD_LEN}).", "#8f3232", False)
    classes = sum(bool(re.search(p, pw)) for p in (r"[a-z]", r"[A-Z]", r"\d", r"[^A-Za-z0-9]"))
    score = classes + (1 if len(pw) >= 16 else 0)
    if score <= 2:
        return ("Strength: Fair — mix uppercase, numbers, or symbols for stronger protection.", "#9a6700", True)
    if score == 3:
        return ("Strength: Good.", "#3b6e1c", True)
    return ("Strength: Strong.", "#2e6b1e", True)


# --------------------------------------------------------------------------- #
# Windows DPAPI (CurrentUser) for scheduled-job passwords
# --------------------------------------------------------------------------- #
def dpapi_available() -> bool:
    return sys.platform.startswith("win")


def dpapi_encrypt(plaintext: str):
    """Encrypt UTF-8 text with Windows DPAPI (same user, same PC). Returns base64 or None."""
    if not dpapi_available() or not plaintext:
        return None
    from ctypes import wintypes

    class DATA_BLOB(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]

    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    crypt32.CryptProtectData.argtypes = [
        ctypes.POINTER(DATA_BLOB), wintypes.LPCWSTR, ctypes.POINTER(DATA_BLOB),
        ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(DATA_BLOB),
    ]
    crypt32.CryptProtectData.restype = wintypes.BOOL
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p

    raw = plaintext.encode("utf-8")
    buf = ctypes.create_string_buffer(raw, len(raw))
    in_blob = DATA_BLOB(len(raw), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
    out_blob = DATA_BLOB()
    if not crypt32.CryptProtectData(ctypes.byref(in_blob), APP_NAME, None, None, None,
                                    0x01, ctypes.byref(out_blob)):
        return None
    try:
        encrypted = ctypes.string_at(out_blob.pbData, out_blob.cbData)
        return base64.b64encode(encrypted).decode("ascii")
    finally:
        kernel32.LocalFree(out_blob.pbData)


def dpapi_decrypt(b64_blob: str):
    """Decrypt a base64 DPAPI blob back to UTF-8 text. Returns None on failure."""
    if not dpapi_available() or not b64_blob:
        return None
    from ctypes import wintypes

    class DATA_BLOB(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]

    try:
        raw = base64.b64decode(b64_blob.encode("ascii"))
    except Exception:
        return None
    if not raw:
        return None

    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    crypt32.CryptUnprotectData.argtypes = [
        ctypes.POINTER(DATA_BLOB), ctypes.POINTER(wintypes.LPWSTR), ctypes.POINTER(DATA_BLOB),
        ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(DATA_BLOB),
    ]
    crypt32.CryptUnprotectData.restype = wintypes.BOOL
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p

    buf = ctypes.create_string_buffer(raw, len(raw))
    in_blob = DATA_BLOB(len(raw), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
    out_blob = DATA_BLOB()
    if not crypt32.CryptUnprotectData(ctypes.byref(in_blob), None, None, None, None,
                                      0x01, ctypes.byref(out_blob)):
        return None
    try:
        decrypted = ctypes.string_at(out_blob.pbData, out_blob.cbData)
        return decrypted.decode("utf-8")
    finally:
        kernel32.LocalFree(out_blob.pbData)


# --------------------------------------------------------------------------- #
# Audit log
# --------------------------------------------------------------------------- #
class AuditLog:
    """Append-only CSV audit log.
    - Every row is complete: no blank cells (BLANK is used where a column doesn't apply).
    - Program/schedule rows are filled with the app's current Method/From/To.
    - If the file is locked (e.g. open in Excel), entries are queued and saved once it's free."""

    def __init__(self, path: str):
        self.path = path
        self._lock = threading.Lock()
        self._pending = []
        self.last_error = None
        self._ctx = {"method": "", "source": "", "destination": ""}
        try:
            self.user = getpass.getuser()
        except Exception:
            self.user = BLANK
        self.computer = platform.node() or BLANK
        self._archive_old_format()

    def set_context(self, method: str, source: str, destination: str):
        self._ctx = {"method": method, "source": source, "destination": destination}

    def _archive_old_format(self):
        """If a log with older columns exists, keep it (renamed) and start a clean one."""
        try:
            if os.path.exists(self.path) and os.path.getsize(self.path) > 0:
                with open(self.path, "r", newline="", encoding="utf-8-sig") as f:
                    header = next(csv.reader(f), [])
                if header != LOG_FIELDS:
                    base, ext = os.path.splitext(self.path)
                    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
                    os.replace(self.path, f"{base}_old_{stamp}{ext}")
        except OSError:
            pass

    def write(self, what, status=OK, run_id="", trigger=BY_PROGRAM, method="",
              item="", source="", destination="", size="", details=""):
        now = datetime.now()
        row = {
            "Date": now.strftime("%Y-%m-%d"),
            "Time": now.strftime("%I:%M:%S %p"),
            "What Happened": what, "Status": status,
            "Method": method or self._ctx["method"],
            "Triggered By": trigger or BY_PROGRAM,
            "File / Folder": item, "From": source or self._ctx["source"],
            "To": destination or self._ctx["destination"],
            "Size": size, "Details": details, "Run #": run_id,
            "User": self.user, "Computer": self.computer,
        }
        for k in LOG_FIELDS:           # guarantee no empty cells
            if not str(row.get(k) or "").strip():
                row[k] = BLANK
        with self._lock:
            self._pending.append(row)
            self._flush_locked()

    def flush(self):
        with self._lock:
            self._flush_locked()

    def _flush_locked(self):
        if not self._pending:
            self.last_error = None
            return
        try:
            new_file = not os.path.exists(self.path) or os.path.getsize(self.path) == 0
            with open(self.path, "a", newline="", encoding="utf-8-sig") as f:
                w = csv.DictWriter(f, fieldnames=LOG_FIELDS)
                if new_file:
                    w.writeheader()
                w.writerows(self._pending)
            self._pending.clear()
            self.last_error = None
        except OSError as e:
            self.last_error = str(e)  # keep queued; retry on next flush

    def read_all(self):
        rows = []
        with self._lock:
            if os.path.exists(self.path):
                try:
                    with open(self.path, "r", newline="", encoding="utf-8-sig") as f:
                        rows = list(csv.DictReader(f))
                except OSError:
                    rows = []
            rows.extend(dict(r) for r in self._pending)
        return rows


# --------------------------------------------------------------------------- #
# Transfer & Restore engine
# --------------------------------------------------------------------------- #
def _norm(p: str) -> str:
    return os.path.normcase(os.path.realpath(os.path.abspath(p)))


def validate_paths(source: str, dest: str):
    """Return an error message, or None if the paths are usable."""
    if not source:
        return "Please choose a source folder."
    if not dest:
        return "Please choose a destination folder."
    if not os.path.isdir(source):
        return "The source folder does not exist."
    s, d = _norm(source), _norm(dest)
    if s == d:
        return "Source and destination cannot be the same folder."
    try:
        if os.path.commonpath([s, d]) == s:
            return "The destination cannot be inside the source folder."
    except ValueError:
        pass  # different drives -> fine
    return None


def unique_path(path: str) -> str:
    base, ext = os.path.splitext(path)
    i = 1
    while True:
        candidate = f"{base} ({i}){ext}"
        if not os.path.exists(candidate):
            return candidate
        i += 1


def unique_archive_paths(dst: str):
    """Return (final_path, part_path, archive_name) that never overwrite an existing file."""
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    base = f"Transfer_{stamp}"
    i = 0
    while True:
        name = f"{base}.7z" if i == 0 else f"{base}_{i}.7z"
        final_path = os.path.join(dst, name)
        part_path = final_path + ".part"
        if not os.path.exists(final_path) and not os.path.exists(part_path):
            return final_path, part_path, name
        i += 1


_run_id_lock = threading.Lock()
_last_run_id = {"base": "", "n": 0}


def new_run_id() -> str:
    """Unique per run, even if two runs start within the same second."""
    base = datetime.now().strftime("R%Y%m%d-%H%M%S")
    with _run_id_lock:
        if base == _last_run_id["base"]:
            _last_run_id["n"] += 1
            return f"{base}-{_last_run_id['n']}"
        _last_run_id.update(base=base, n=1)
        return base


def _safe_remove(path: str):
    try:
        if path and os.path.exists(path):
            os.remove(path)
    except OSError:
        pass


def _remove_empty_subdirs(src: str) -> int:
    removed = 0
    for root, _d, _f in os.walk(src, topdown=False):
        if os.path.normcase(root) == os.path.normcase(src):
            continue
        try:
            os.rmdir(root)  # only succeeds if empty
            removed += 1
        except OSError:
            pass
    return removed


def _is_bad_password_error(e: Exception) -> bool:
    name = type(e).__name__.lower()
    msg = str(e).lower()
    if any(k in name for k in ("password", "bad7z", "crc", "lzma")):
        return True
    if any(k in msg for k in ("password", "corrupt", "crc", "header", "decrypt", "lzma", "padding")):
        return True
    return False


def run_transfer(job: dict, trigger: str, log: AuditLog, on_progress, cancel: threading.Event,
                 password: str = "") -> dict:
    """Dispatch to either protected 7z AES-256 streaming transfer or plain v1.2 transfer."""
    if job.get("protect"):
        return _run_protected_transfer(job, trigger, log, on_progress, cancel, password)
    return _run_plain_transfer(job, trigger, log, on_progress, cancel)


def _run_protected_transfer(job: dict, trigger: str, log: AuditLog, on_progress,
                            cancel: threading.Event, password: str) -> dict:
    src, dst = job["source"], job["destination"]
    mode = job["mode"]
    level = job.get("level", "Normal")
    if level not in COMPRESSION_LEVELS:
        level = "Normal"
    method = method_label(mode)
    verb_past = "copied" if mode == "copy" else "moved"
    verb = "copy" if mode == "copy" else "move"
    run_id = new_run_id()
    t0 = time.time()
    result = {"ok": 0, "skipped": 0, "failed": 0, "total": 0, "bytes": 0,
              "cancelled": False, "run_id": run_id}

    def w(what, status, item="", size="", details=""):
        log.write(what, status, run_id, trigger, method, item, src, dst, size, details)

    if not HAS_PY7ZR:
        msg = "The py7zr library is not installed. Run 'pip install py7zr' to use compression & encryption."
        w(EV_FINISH, FAILED, details=msg)
        result.update(error=msg, status=FAILED, summary=msg)
        return result

    if not password or len(password) < MIN_PASSWORD_LEN:
        msg = f"A password of at least {MIN_PASSWORD_LEN} characters is required for protected transfers."
        w(EV_FINISH, FAILED, details=f"The transfer did not run. {msg}")
        result.update(error=msg, status=FAILED, summary=msg)
        return result

    err = validate_paths(src, dst)
    if err:
        w(EV_FINISH, FAILED, details=f"The transfer did not run. {err}")
        result.update(error=err, status=FAILED, summary=err)
        return result

    try:
        os.makedirs(dst, exist_ok=True)
    except OSError as e:
        msg = f"The destination folder could not be created. {explain_error(e)}"
        w(EV_FINISH, FAILED, details=msg)
        result.update(error=msg, status=FAILED, summary=msg)
        return result

    # Inventory source files and empty subdirectories
    files, empty_dirs = [], []
    est_bytes = 0
    for root, dnames, fnames in os.walk(src):
        rel_root = os.path.relpath(root, src)
        if rel_root != "." and not dnames and not fnames:
            empty_dirs.append(rel_root)
        for name in fnames:
            rel = name if rel_root == "." else os.path.join(rel_root, name)
            files.append(rel)
            try:
                est_bytes += os.path.getsize(os.path.join(src, rel))
            except OSError:
                pass
    result["total"] = len(files)

    if len(files) == 0:
        w(EV_START, OK, details=f"Found 0 files to {verb} (protected 7z, AES-256, {level} compression).")
        summary = "Nothing to transfer - the source folder has no files."
        w(EV_FINISH, OK, size="0 B", details=summary)
        result.update(status=OK, summary=summary)
        return result

    # Free space check on destination before writing anything
    try:
        free_bytes = shutil.disk_usage(dst).free
        needed_bytes = est_bytes + (1024 * 1024)
        if free_bytes < needed_bytes:
            msg = (f"Not enough free space on the destination drive "
                   f"({fmt_size(free_bytes)} available, need at least {fmt_size(needed_bytes)}).")
            w(EV_FINISH, FAILED, details=f"The transfer did not run. {msg}")
            result.update(error=msg, status=FAILED, summary=msg)
            return result
    except OSError:
        pass

    final_path, part_path, arc_name = unique_archive_paths(dst)
    w(EV_START, OK,
      details=f"Found {n_files(len(files))} to {verb} into encrypted archive '{arc_name}' "
              f"(7z, AES-256, {level} compression).")

    filters = [
        {"id": py7zr.FILTER_LZMA2, "preset": COMPRESSION_LEVELS[level]},
        {"id": py7zr.FILTER_CRYPTO_AES256_SHA256},
    ]

    added_files = []  # list of (rel, full_src_path, size)
    total_orig_bytes = 0
    archive_write_err = None

    try:
        with py7zr.SevenZipFile(part_path, mode="w", filters=filters,
                                password=password, header_encryption=True) as z:
            for i, rel in enumerate(files, 1):
                if cancel.is_set():
                    result["cancelled"] = True
                    break
                s_path = os.path.join(src, rel)
                on_progress(i - 1, len(files), f"Archiving: {rel}")
                try:
                    # Pre-verify readability so a locked/missing file never corrupts the archive stream
                    with open(s_path, "rb"):
                        pass
                    size = os.path.getsize(s_path)
                    arc_entry = rel.replace(os.sep, "/")
                    z.write(s_path, arcname=arc_entry)
                    added_files.append((rel, s_path, size))
                    total_orig_bytes += size
                    w(EV_COPY, OK, rel, fmt_size(size), "Added to the encrypted archive.")
                except Exception as e:
                    result["failed"] += 1
                    w(EV_COPY, FAILED, rel, "", f"Could not add this file to the archive. {explain_error(e)}")

            if not result["cancelled"]:
                for rel_dir in empty_dirs:
                    try:
                        z.write(os.path.join(src, rel_dir), arcname=rel_dir.replace(os.sep, "/"))
                    except Exception:
                        pass
    except Exception as e:
        archive_write_err = e

    # Handle Stop button -> clean up unfinished .part file
    if result["cancelled"]:
        _safe_remove(part_path)
        on_progress(len(files), len(files), "")
        summary = "Stopped by the user. Unfinished archive was removed and originals were left untouched."
        w(EV_FINISH, STOPPED, size="0 B", details=summary)
        result.update(status=STOPPED, summary=summary)
        return result

    if archive_write_err is not None:
        _safe_remove(part_path)
        on_progress(len(files), len(files), "")
        msg = f"Could not create the encrypted archive. Originals were left untouched. {explain_error(archive_write_err)}"
        w(EV_ARC_CREATED, FAILED, arc_name, BLANK, msg)
        w(EV_FINISH, FAILED, size="0 B", details=msg)
        result["failed"] += 1
        result.update(status=FAILED, summary=msg)
        return result

    if not added_files:
        _safe_remove(part_path)
        on_progress(len(files), len(files), "")
        msg = "No readable files could be added to the archive. Originals were left untouched."
        w(EV_ARC_CREATED, FAILED, arc_name, BLANK, msg)
        w(EV_FINISH, FAILED, size="0 B", details=msg)
        result.update(status=FAILED, summary=msg)
        return result

    # Atomic rename: .part -> .7z
    try:
        os.replace(part_path, final_path)
        arc_size = os.path.getsize(final_path)
    except OSError as e:
        _safe_remove(part_path)
        on_progress(len(files), len(files), "")
        msg = f"Could not finalize the archive file. Originals were left untouched. {explain_error(e)}"
        w(EV_ARC_CREATED, FAILED, arc_name, BLANK, msg)
        w(EV_FINISH, FAILED, size="0 B", details=msg)
        result["failed"] += 1
        result.update(status=FAILED, summary=msg)
        return result

    if total_orig_bytes > 0:
        saved_pct = round((1.0 - (arc_size / total_orig_bytes)) * 100)
        ratio_txt = f"{saved_pct}% saved" if saved_pct >= 0 else f"{abs(saved_pct)}% larger"
    else:
        ratio_txt = "0% saved"

    w(EV_ARC_CREATED, OK, arc_name, fmt_size(arc_size),
      f"Original {fmt_size(total_orig_bytes) or '0 B'} → {fmt_size(arc_size) or '0 B'} "
      f"({ratio_txt}) · 7z, AES-256, {level} compression.")

    # Verify: re-read archive, test-decrypt all entries, and compute SHA-256
    on_progress(len(files), len(files), f"Verifying {arc_name}...")
    verified = False
    verify_err = ""
    digest = ""
    try:
        with py7zr.SevenZipFile(final_path, mode="r", password=password) as z:
            bad_entry = z.testzip()
            if bad_entry is not None:
                verify_err = f"Integrity check failed on '{bad_entry}'."
            else:
                names = set(z.getnames())
                missing = [rel for rel, _, _ in added_files if rel.replace(os.sep, "/") not in names]
                if missing:
                    verify_err = f"{len(missing)} expected file(s) missing from the verified archive."
                else:
                    digest = sha256_file(final_path)
                    verified = True
    except Exception as e:
        verify_err = explain_error(e)

    if not verified:
        w(EV_ARC_VERIFIED, FAILED, arc_name, BLANK,
          f"Verification failed. Originals were left untouched. {verify_err}")
        result["failed"] += 1
        summary = f"Archive '{arc_name}' failed verification. Originals were left untouched."
        w(EV_FINISH, FAILED, size=fmt_size(arc_size) or "0 B", details=summary)
        result.update(status=FAILED, summary=summary)
        on_progress(len(files), len(files), "")
        return result

    w(EV_ARC_VERIFIED, OK, arc_name, fmt_size(arc_size),
      f"Test-decrypt passed · SHA-256 {digest}.")

    # Move mode: delete originals ONLY after verification passed, and ONLY files added to the archive
    if mode == "move":
        for rel, s_path, size in added_files:
            try:
                os.remove(s_path)
                result["ok"] += 1
                result["bytes"] += size
                w(EV_MOVE, OK, rel, fmt_size(size), "Original removed after the archive was verified.")
            except Exception as e:
                result["failed"] += 1
                w(EV_MOVE, FAILED, rel, fmt_size(size),
                  f"Archive is verified and safe, but the original could not be removed. {explain_error(e)}")
        removed = _remove_empty_subdirs(src)
        if removed:
            w(EV_FOLDERS_REMOVED, OK, size=BLANK,
              details=f"Removed {removed} empty folder{'s' if removed != 1 else ''} "
                      f"from the source folder after the move.")
    else:
        result["ok"] = len(added_files)
        result["bytes"] = total_orig_bytes

    on_progress(len(files), len(files), "")
    summary = (f"{n_files(result['ok'])} {verb_past} into encrypted archive '{arc_name}' "
               f"({fmt_size(total_orig_bytes) or '0 B'} → {fmt_size(arc_size) or '0 B'}, {ratio_txt}) "
               f"in {fmt_duration(time.time() - t0)}.")
    if result["failed"]:
        summary += f" {result['failed']} failed - see the FAILED rows for this run."
    status = FAILED if result["failed"] else OK
    w(EV_FINISH, status, size=fmt_size(arc_size) or "0 B", details=summary)
    result.update(status=status, summary=summary, archive=final_path, sha256=digest)
    return result


def _run_plain_transfer(job: dict, trigger: str, log: AuditLog, on_progress, cancel: threading.Event) -> dict:
    """Original v1.2 plain Copy/Move behaviour (when compression & encryption is unchecked)."""
    src, dst = job["source"], job["destination"]
    mode, conflict = job["mode"], job["conflict"]
    method = method_label(mode)
    file_event = EV_COPY if mode == "copy" else EV_MOVE
    verb_past = "copied" if mode == "copy" else "moved"
    verb = "copy" if mode == "copy" else "move"
    run_id = new_run_id()
    t0 = time.time()
    result = {"ok": 0, "skipped": 0, "failed": 0, "total": 0, "bytes": 0,
              "cancelled": False, "run_id": run_id}

    def w(what, status, item="", size="", details=""):
        log.write(what, status, run_id, trigger, method, item, src, dst, size, details)

    err = validate_paths(src, dst)
    if err:
        w(EV_FINISH, FAILED, details=f"The transfer did not run. {err}")
        result.update(error=err, status=FAILED, summary=err)
        return result

    try:
        os.makedirs(dst, exist_ok=True)
    except OSError as e:
        msg = f"The destination folder could not be created. {explain_error(e)}"
        w(EV_FINISH, FAILED, details=msg)
        result.update(error=msg, status=FAILED, summary=msg)
        return result

    dirs, files = [], []
    for root, _dnames, fnames in os.walk(src):
        rel_root = os.path.relpath(root, src)
        dirs.append(rel_root)
        for name in fnames:
            files.append(name if rel_root == "." else os.path.join(rel_root, name))
    result["total"] = len(files)

    w(EV_START, OK, details=f"Found {n_files(len(files))} to {verb}. "
                            f"If a file already exists: {CONFLICT_WORDS.get(conflict, conflict)}.")

    for rel in dirs:
        if rel == ".":
            continue
        try:
            os.makedirs(os.path.join(dst, rel), exist_ok=True)
        except OSError as e:
            w(EV_FOLDER_FAILED, FAILED, rel, details=f"Could not create this folder. {explain_error(e)}")

    for i, rel in enumerate(files, 1):
        if cancel.is_set():
            result["cancelled"] = True
            break
        s_path = os.path.join(src, rel)
        d_path = os.path.join(dst, rel)
        on_progress(i - 1, len(files), rel)
        extra = ""
        try:
            size = os.path.getsize(s_path)
            if os.path.exists(d_path):
                if conflict == "skip":
                    result["skipped"] += 1
                    note = "Already exists in the destination, so it was left unchanged."
                    if mode == "move":
                        note += " The original stays in the source folder."
                    w(file_event, SKIPPED, rel, fmt_size(size), note)
                    continue
                if conflict == "overwrite":
                    os.remove(d_path)
                    extra = " Replaced the existing file in the destination."
                else:
                    d_path = unique_path(d_path)
                    extra = (f" A file with this name already existed, "
                             f"so it was saved as '{os.path.basename(d_path)}'.")
            if mode == "copy":
                shutil.copy2(s_path, d_path)
            else:
                shutil.move(s_path, d_path)
            result["ok"] += 1
            result["bytes"] += size
            w(file_event, OK, rel, fmt_size(size), f"{verb_past.capitalize()} successfully.{extra}")
        except Exception as e:
            result["failed"] += 1
            w(file_event, FAILED, rel, "", f"Could not {verb} this file. {explain_error(e)}")

    if mode == "move" and not result["cancelled"]:
        removed = _remove_empty_subdirs(src)
        if removed:
            w(EV_FOLDERS_REMOVED, OK, size=BLANK,
              details=f"Removed {removed} empty folder{'s' if removed != 1 else ''} "
                      f"from the source folder after the move.")

    on_progress(len(files), len(files), "")

    if result["total"] == 0:
        summary = "Nothing to transfer - the source folder has no files."
    else:
        summary = f"{n_files(result['ok'])} {verb_past} ({fmt_size(result['bytes']) or '0 B'}) in " \
                  f"{fmt_duration(time.time() - t0)}."
        if result["skipped"]:
            summary += f" {result['skipped']} skipped (already in the destination)."
        if result["failed"]:
            summary += f" {result['failed']} failed - see the FAILED rows for this run."
    if result["cancelled"]:
        status = STOPPED
        summary = "Stopped by the user. " + summary
    elif result["failed"]:
        status = FAILED
    else:
        status = OK
    w(EV_FINISH, status, size=fmt_size(result["bytes"]) or "0 B", details=summary)
    result["status"], result["summary"] = status, summary
    return result


class _RestoreProgress(ExtractCallback):
    def __init__(self, total_files: int, on_progress):
        self.total = max(total_files, 1)
        self.done = 0
        self.on_progress = on_progress

    def report_start_preparation(self):
        pass

    def report_start(self, processing_file_path, processing_bytes):
        self.on_progress(self.done, self.total, f"Extracting: {processing_file_path}")

    def report_update(self, decompressed_bytes):
        pass

    def report_end(self, processing_file_path, wrote_bytes):
        self.done = min(self.done + 1, self.total)
        self.on_progress(self.done, self.total, f"Extracted: {processing_file_path}")

    def report_warning(self, message):
        pass

    def report_postprocess(self):
        pass


def run_restore(archive_path: str, password: str, output_dir: str, log: AuditLog, on_progress) -> dict:
    """Test-decrypt, extract, and verify a 7z archive with zero partial output on wrong password."""
    arc_name = os.path.basename(archive_path) if archive_path else BLANK
    arc_size = ""
    if archive_path and os.path.isfile(archive_path):
        try:
            arc_size = fmt_size(os.path.getsize(archive_path))
        except OSError:
            arc_size = ""

    def log_restore(status, details):
        log.write(EV_ARC_RESTORED, status, run_id=BLANK, trigger=BY_RESTORE, method="Restore",
                  item=arc_name, source=archive_path, destination=output_dir,
                  size=arc_size or BLANK, details=details)

    if not HAS_PY7ZR:
        msg = "The py7zr library is not installed. Run 'pip install py7zr' to restore encrypted archives."
        log_restore(FAILED, msg)
        return {"status": FAILED, "summary": msg}

    if not archive_path or not os.path.isfile(archive_path):
        msg = "Please choose an existing .7z archive file."
        log_restore(FAILED, msg)
        return {"status": FAILED, "summary": msg}

    if not password:
        msg = "Please enter the archive password."
        return {"status": FAILED, "summary": msg}

    if not output_dir:
        msg = "Please choose an output folder."
        return {"status": FAILED, "summary": msg}

    t0 = time.time()
    try:
        # Step 1: Test-decrypt BEFORE writing anything to disk (no partial output on wrong password)
        on_progress(0, 1, "Checking password and verifying archive...")
        with py7zr.SevenZipFile(archive_path, mode="r", password=password) as z:
            bad = z.testzip()
            if bad is not None:
                msg = f"Archive integrity check failed on '{bad}'. No files were extracted."
                log_restore(FAILED, msg)
                return {"status": FAILED, "summary": msg}
            entries = z.list()

        # Guard against unsafe paths inside archive
        out_real = os.path.normcase(os.path.realpath(os.path.abspath(output_dir)))
        file_entries = []
        for info in entries:
            target = os.path.normcase(os.path.realpath(os.path.abspath(os.path.join(output_dir, info.filename))))
            if os.path.commonpath([out_real, target]) != out_real:
                msg = f"Blocked unsafe path inside archive ('{info.filename}'). No files were extracted."
                log_restore(FAILED, msg)
                return {"status": FAILED, "summary": msg}
            if not info.is_directory:
                file_entries.append(info.filename)

        os.makedirs(output_dir, exist_ok=True)

        # Step 2: Extract with progress
        cb = _RestoreProgress(len(file_entries), on_progress)
        with py7zr.SevenZipFile(archive_path, mode="r", password=password) as z:
            z.extractall(path=output_dir, callback=cb)

        # Step 3: Verify extracted files exist on disk + hash the archive
        on_progress(len(file_entries), max(len(file_entries), 1), "Verifying restored files...")
        missing = [fn for fn in file_entries if not os.path.isfile(os.path.join(output_dir, fn))]
        if missing:
            msg = f"Extraction finished, but {len(missing)} file(s) could not be verified on disk."
            log_restore(FAILED, msg)
            return {"status": FAILED, "summary": msg}

        digest = sha256_file(archive_path)
        on_progress(max(len(file_entries), 1), max(len(file_entries), 1), "")
        msg = (f"Restored {n_files(len(file_entries))} and verified in {fmt_duration(time.time() - t0)} "
               f"· SHA-256 {digest}.")
        log_restore(OK, msg)
        return {"status": OK, "summary": msg, "count": len(file_entries), "sha256": digest}

    except Exception as e:
        on_progress(0, 1, "")
        if _is_bad_password_error(e):
            msg = "Wrong password, or the archive file is damaged. No files were extracted."
        else:
            msg = f"Could not restore the archive. {explain_error(e)}"
        log_restore(FAILED, msg)
        return {"status": FAILED, "summary": msg}


# --------------------------------------------------------------------------- #
# HTML report
# --------------------------------------------------------------------------- #
REPORT_CSS = """
*{box-sizing:border-box}
body{font-family:'Segoe UI',system-ui,-apple-system,Arial,sans-serif;margin:0;background:#f3f5f8;color:#1c2430}
.wrap{max-width:1180px;margin:0 auto;padding:28px 20px 60px}
h1{margin:0 0 4px;font-size:26px}
.sub{color:#5b6675;font-size:13px;margin-bottom:22px;word-break:break-all}
h2{font-size:17px;margin:32px 0 10px}
.muted{color:#5b6675;font-size:13px}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:12px}
.tile{background:#fff;border-radius:10px;padding:14px 16px;box-shadow:0 1px 3px rgba(0,0,0,.08);border-top:5px solid #8a94a3}
.tile .n{font-size:30px;font-weight:700}.tile .l{color:#5b6675;font-size:13px}
.tile.ok{border-top-color:#70ad3e}.tile.skipped{border-top-color:#d99a1e}.tile.failed{border-top-color:#8f3232}
.tile.failed .n{color:#8f3232}
.card{background:#fff;border-radius:10px;box-shadow:0 1px 3px rgba(0,0,0,.08);overflow:hidden}
.alert{border-radius:10px;padding:12px 16px;font-weight:600}
.alert.good{background:#eef6e7;border-left:6px solid #70ad3e}
.alert.bad{background:#f6e6e6;border-left:6px solid #8f3232;color:#8f3232}
details.run{background:#fff;border-radius:10px;margin:12px 0;box-shadow:0 1px 3px rgba(0,0,0,.08);overflow:hidden;border-left:6px solid #8a94a3}
details.run.ok{border-left-color:#70ad3e}details.run.failed{border-left-color:#8f3232}
details.run.stopped{border-left-color:#6b7685}details.run.skipped{border-left-color:#d99a1e}
details.run>summary{cursor:pointer;padding:12px 16px;list-style:none}
details.run>summary::-webkit-details-marker{display:none}
.head{display:flex;flex-wrap:wrap;gap:10px;align-items:center}
.head:before{content:'\\25B8';color:#8a94a3}
details.run[open] .head:before{content:'\\25BE'}
.when{font-weight:700;font-size:15px}
.pill{background:#e8edf3;color:#3b4654;border-radius:999px;padding:2px 10px;font-size:12px;font-weight:600}
.pill.enc{background:#e3f1dc;color:#214b0c}
.sumline{margin:6px 0 0 20px;color:#2b3542;font-size:14px}
.meta{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:8px 18px;padding:4px 16px 14px 36px;font-size:13px}
.meta b{display:block;color:#5b6675;font-size:11px;text-transform:uppercase;letter-spacing:.04em}
.meta span{word-break:break-all}
.mono{font-family:Consolas,'Courier New',monospace;font-size:12px}
.badge{display:inline-block;padding:2px 11px;border-radius:999px;font-size:12px;font-weight:700;letter-spacing:.03em;background:#8a94a3;color:#fff}
.badge.ok{background:#70ad3e;color:#14290a}.badge.failed{background:#8f3232;color:#fff}
.badge.skipped{background:#d99a1e;color:#2b1d00}.badge.stopped{background:#6b7685;color:#fff}
.tablewrap{overflow-x:auto}
table{width:100%;border-collapse:collapse;font-size:13px}
th{background:#f3f5f8;text-align:left;padding:8px 12px;color:#4a5668;font-weight:600;white-space:nowrap}
td{padding:7px 12px;border-top:1px solid #edf0f4;vertical-align:top;word-break:break-word}
td.nw{white-space:nowrap}
tr.r-failed td{background:#f6e6e6}tr.r-skipped td{background:#fdf4de}tr.r-stopped td{background:#eceff3}
details.full{margin-top:12px}details.full>summary{cursor:pointer;font-weight:600;padding:10px 0}
@media print{body{background:#fff}.card,details.run{box-shadow:none;border:1px solid #ddd}details.run{break-inside:avoid}}
"""


def _sk(status: str) -> str:
    return {OK: "ok", FAILED: "failed", SKIPPED: "skipped", STOPPED: "stopped"}.get((status or "").upper(), "info")


def _extract_sha256(details: str) -> str:
    m = re.search(r"SHA-256\s+([0-9a-fA-F]{64})", details or "")
    return m.group(1) if m else ""


def build_report_html(rows, log_path, user, computer) -> str:
    esc = lambda s: html.escape(str(s if s is not None else ""))
    g = lambda r, k: (r.get(k) or "")
    badge = lambda st: f'<span class="badge {_sk(st)}">{esc(st)}</span>'
    rowcls = lambda st: f' class="r-{_sk(st)}"' if _sk(st) in ("failed", "skipped", "stopped") else ""

    runs, order = {}, []
    for r in rows:
        rid = g(r, "Run #")
        if rid and rid != BLANK:
            if rid not in runs:
                runs[rid] = []
                order.append(rid)
            runs[rid].append(r)
    other = [r for r in rows if g(r, "Run #") in ("", BLANK)]

    # Avoid double-counting files in protected Move runs (which log Copy file -> Move file)
    file_rows = [
        r for r in rows
        if g(r, "What Happened") in (EV_COPY, EV_MOVE)
        and not (g(r, "Method") == "Move" and g(r, "What Happened") == EV_COPY
                 and "encrypted archive" in g(r, "Details"))
    ]
    n_ok = sum(1 for r in file_rows if g(r, "Status") == OK)
    n_skip = sum(1 for r in file_rows if g(r, "Status") == SKIPPED)
    n_fail = sum(1 for r in file_rows if g(r, "Status") == FAILED)

    def table(items, cols, nowrap=("Date", "Time", "Status", "Size", "Method", "Triggered By", "Run #")):
        out = ['<div class="tablewrap"><table><tr>' + "".join(f"<th>{esc(c)}</th>" for c in cols) + "</tr>"]
        for r in items:
            tds = []
            for c in cols:
                v = g(r, c)
                cell = badge(v) if c == "Status" else esc(v)
                tds.append(f'<td class="{"nw" if c in nowrap else ""}">{cell}</td>')
            out.append(f"<tr{rowcls(g(r, 'Status'))}>" + "".join(tds) + "</tr>")
        out.append("</table></div>")
        return "".join(out)

    parts = [
        "<!doctype html><html><head><meta charset='utf-8'><title>File Transfer Audit Report</title>"
        f"<style>{REPORT_CSS}</style></head><body><div class='wrap'>",
        "<h1>File Transfer Audit Report</h1>",
        f"<div class='sub'>Generated {datetime.now().strftime('%b %d, %Y at %I:%M %p')} · "
        f"by {esc(user)} on {esc(computer)} · Source log: {esc(log_path)}</div>",
        "<div class='tiles'>"
        f"<div class='tile'><div class='n'>{len(order)}</div><div class='l'>Transfers run</div></div>"
        f"<div class='tile ok'><div class='n'>{n_ok}</div><div class='l'>Files OK</div></div>"
        f"<div class='tile skipped'><div class='n'>{n_skip}</div><div class='l'>Files skipped</div></div>"
        f"<div class='tile failed'><div class='n'>{n_fail}</div><div class='l'>Files failed</div></div>"
        "</div>",
    ]

    # ---- Needs attention (includes failed archive verifications and failed restores) ----
    failed_runs = {g(r, "Run #") for r in rows
                   if g(r, "Status") == FAILED and g(r, "What Happened") != EV_FINISH}
    attention = [r for r in rows if g(r, "Status") == FAILED
                 and not (g(r, "What Happened") == EV_FINISH and g(r, "Run #") in failed_runs)]
    parts.append("<h2>Needs attention</h2>")
    if not attention:
        parts.append("<div class='alert good'>✔ No problems found - nothing has failed.</div>")
    else:
        shown = list(reversed(attention))[:300]
        parts.append(f"<div class='alert bad'>✖ {len(attention)} item(s) failed</div>"
                     "<div class='card' style='margin-top:10px'>"
                     + table(shown, ["Date", "Time", "What Happened", "File / Folder", "From", "To", "Details"])
                     + "</div>")
        if len(attention) > len(shown):
            parts.append(f"<div class='muted'>…and {len(attention) - len(shown)} older items. "
                         "See the full audit table below.</div>")

    # ---- Transfer runs ----
    parts.append("<h2>Transfer runs (newest first)</h2>")
    if not order:
        parts.append("<div class='muted'>No transfers have been run yet.</div>")
    for rid in reversed(order):
        rr = runs[rid]
        start = next((r for r in rr if g(r, "What Happened") == EV_START), rr[0])
        end = next((r for r in rr if g(r, "What Happened") == EV_FINISH), None)
        arc_created = next((r for r in rr if g(r, "What Happened") == EV_ARC_CREATED), None)
        arc_verified = next((r for r in rr if g(r, "What Happened") == EV_ARC_VERIFIED), None)
        first = rr[0]
        if end:
            status, summary = g(end, "Status"), g(end, "Details")
        else:
            status = FAILED
            summary = "No finish record - the program may have been closed in the middle of this transfer."
        items = [r for r in rr if g(r, "What Happened") not in (EV_START, EV_FINISH)]
        cls = _sk(status)
        open_attr = " open" if cls in ("failed", "stopped") else ""

        enc_pill = "<span class='pill enc'>7z · AES-256</span>" if arc_created else ""
        archive_meta = ""
        if arc_created or arc_verified:
            arc_name = g(arc_created or arc_verified, "File / Folder")
            comp_txt = g(arc_created, "Details") if arc_created else BLANK
            sha_txt = _extract_sha256(g(arc_verified, "Details")) if arc_verified else ""
            archive_meta = (
                f"<div><b>Archive</b><span>{esc(arc_name)}</span></div>"
                f"<div><b>Compression &amp; Encryption</b><span>{esc(comp_txt)}</span></div>"
                f"<div><b>SHA-256</b><span class='mono'>{esc(sha_txt or BLANK)}</span></div>"
            )

        parts.append(
            f"<details class='run {cls}'{open_attr}><summary><div class='head'>"
            f"{badge(status)}<span class='when'>{esc(g(first, 'Date'))} · {esc(g(first, 'Time'))}</span>"
            f"<span class='pill'>{esc(g(start, 'Method'))}</span>"
            f"<span class='pill'>via {esc(g(start, 'Triggered By'))}</span>{enc_pill}</div>"
            f"<div class='sumline'>{esc(summary)}</div></summary>"
            "<div class='meta'>"
            f"<div><b>Method</b><span>{esc(g(start, 'Method'))}</span></div>"
            f"<div><b>Triggered by</b><span>{esc(g(start, 'Triggered By'))}</span></div>"
            f"<div><b>From (source)</b><span>{esc(g(start, 'From'))}</span></div>"
            f"<div><b>To (destination)</b><span>{esc(g(start, 'To'))}</span></div>"
            f"<div><b>Run #</b><span>{esc(rid)}</span></div>"
            f"<div><b>Total size</b><span>{esc(g(end, 'Size') if end else BLANK)}</span></div>"
            f"{archive_meta}"
            "</div>"
            + (table(items, ["Time", "What Happened", "Status", "File / Folder", "Size", "Details"])
               if items else "<div class='meta muted'>No file activity in this run.</div>")
            + "</details>")

    # ---- Program, restore & schedule activity ----
    parts.append("<h2>Program, restore &amp; schedule activity (newest first)</h2>")
    if other:
        parts.append("<div class='card'>" + table(
            list(reversed(other)),
            ["Date", "Time", "What Happened", "Status", "Method", "Triggered By",
             "File / Folder", "From", "To", "Size", "Details"])
            + "</div>")
    else:
        parts.append("<div class='muted'>Nothing recorded yet.</div>")

    # ---- Full table, every column ----
    parts.append("<details class='full'><summary>Full audit table - every column, every entry</summary>"
                 "<div class='card'>" + table(list(reversed(rows)), LOG_FIELDS) + "</div></details>")
    parts.append("</div></body></html>")
    return "".join(parts)


# --------------------------------------------------------------------------- #
# GUI
# --------------------------------------------------------------------------- #
class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title(f"{APP_NAME}  v{APP_VERSION}")
        self.geometry("1120x820")
        self.minsize(920, 740)

        self.log = AuditLog(LOG_FILE)
        self.q = queue.Queue()
        self.cancel = threading.Event()
        self.running = False
        self.restoring = False
        self.job = None             # frozen job config for the pending schedule (never contains plaintext password)
        self.next_run = None        # datetime of the next scheduled run
        self._sched_password = ""   # kept in memory only (persisted via Windows DPAPI only while scheduled)
        self._missed = None         # (job, when) of a schedule missed while the program was closed
        self._row_cache = {}

        # Transfer tab vars
        self.src_var = tk.StringVar()
        self.dst_var = tk.StringVar()
        self.mode_var = tk.StringVar(value="copy")
        self.conflict_var = tk.StringVar(value="Skip existing files")
        self.protect_var = tk.BooleanVar(value=True)
        self.level_var = tk.StringVar(value="Normal")
        self.pw_var = tk.StringVar()
        self.pw_confirm_var = tk.StringVar()
        self.show_pw_var = tk.BooleanVar(value=False)
        self.date_var = tk.StringVar()
        self.hour_var = tk.StringVar()
        self.min_var = tk.StringVar()
        self.repeat_var = tk.StringVar(value="Once")

        # Restore tab vars
        self.res_arc_var = tk.StringVar()
        self.res_pw_var = tk.StringVar()
        self.res_show_pw_var = tk.BooleanVar(value=False)
        self.res_out_var = tk.StringVar()

        # Audit log tab vars
        self.show_var = tk.StringVar(value="All activity")
        self.search_var = tk.StringVar()

        self._build_ui()
        self._set_default_schedule_time()
        self._load_settings()

        # Wire live UI state updates
        self._sync_log_context()
        for v in (self.src_var, self.dst_var, self.mode_var):
            v.trace_add("write", self._sync_log_context)
        for v in (self.protect_var, self.pw_var, self.pw_confirm_var):
            v.trace_add("write", self._update_protection_ui)
        self._update_protection_ui()

        self.log.write(EV_OPENED, OK, details=f"The program started (version {APP_VERSION}). "
                                              f"Log files are saved in: {APP_DIR}")
        if self._missed:
            job, when = self._missed
            self.log.write(EV_SCHED_MISSED, FAILED, trigger=BY_SCHEDULE, method=method_label(job.get("mode")),
                           source=job.get("source", ""), destination=job.get("destination", ""),
                           details=f"The program was closed at the scheduled time "
                                   f"({when.strftime(NICE_DT)}), so this transfer did not run.")
        self.refresh_log()
        self.protocol("WM_DELETE_WINDOW", self._on_close)
        self.after(150, self._poll_queue)
        self.after(1000, self._tick)

    # ---------------- UI ---------------- #
    def _build_ui(self):
        style = ttk.Style(self)
        try:
            style.theme_use("vista" if "vista" in style.theme_names() else "clam")
        except tk.TclError:
            pass
        style.configure("Treeview", rowheight=24)
        style.configure("Treeview.Heading", font=("Segoe UI", 9, "bold"))
        style.configure("Big.TButton", padding=(14, 6))

        nb = ttk.Notebook(self)
        nb.pack(fill="both", expand=True, padx=8, pady=8)
        self.tab_transfer = ttk.Frame(nb, padding=10)
        self.tab_restore = ttk.Frame(nb, padding=10)
        self.tab_log = ttk.Frame(nb, padding=10)
        nb.add(self.tab_transfer, text="  Transfer  ")
        nb.add(self.tab_restore, text="  Restore  ")
        nb.add(self.tab_log, text="  Audit Log  ")
        self._build_transfer_tab(self.tab_transfer)
        self._build_restore_tab(self.tab_restore)
        self._build_log_tab(self.tab_log)

    def _build_transfer_tab(self, p):
        # Folders
        f = ttk.LabelFrame(p, text="Folders", padding=10)
        f.pack(fill="x")
        f.columnconfigure(1, weight=1)
        ttk.Label(f, text="Source:").grid(row=0, column=0, sticky="w", pady=3)
        ttk.Entry(f, textvariable=self.src_var).grid(row=0, column=1, sticky="ew", padx=6)
        ttk.Button(f, text="Browse...", command=lambda: self._browse_dir(self.src_var)).grid(row=0, column=2)
        ttk.Label(f, text="Destination:").grid(row=1, column=0, sticky="w", pady=3)
        ttk.Entry(f, textvariable=self.dst_var).grid(row=1, column=1, sticky="ew", padx=6)
        ttk.Button(f, text="Browse...", command=lambda: self._browse_dir(self.dst_var)).grid(row=1, column=2)

        # Transfer options
        o = ttk.LabelFrame(p, text="Transfer options", padding=10)
        o.pack(fill="x", pady=(8, 0))
        ttk.Label(o, text="Method:").grid(row=0, column=0, sticky="w")
        ttk.Radiobutton(o, text="Copy (keep originals)", variable=self.mode_var, value="copy").grid(
            row=0, column=1, padx=8, sticky="w")
        ttk.Radiobutton(o, text="Move (remove from source after verification)",
                        variable=self.mode_var, value="move").grid(row=0, column=2, padx=8, sticky="w")

        self.conflict_lbl = ttk.Label(o, text="If a file already exists:")
        self.conflict_lbl.grid(row=1, column=0, sticky="w", pady=(8, 0))
        self.conflict_cb = ttk.Combobox(o, textvariable=self.conflict_var, values=list(CONFLICT_CHOICES),
                                        state="readonly", width=30)
        self.conflict_cb.grid(row=1, column=1, columnspan=2, sticky="w", padx=8, pady=(8, 0))

        # Protection panel
        pr_box = ttk.LabelFrame(p, text="Protection (Compression & Encryption)", padding=10)
        pr_box.pack(fill="x", pady=(8, 0))
        pr_box.columnconfigure(1, weight=1)
        pr_box.columnconfigure(3, weight=1)

        ttk.Checkbutton(
            pr_box, text="Compress and encrypt (7z, AES-256, file names hidden)",
            variable=self.protect_var
        ).grid(row=0, column=0, columnspan=4, sticky="w")

        self.pw_lbl = ttk.Label(pr_box, text="Password:")
        self.pw_lbl.grid(row=1, column=0, sticky="w", pady=(8, 2))
        self.pw_entry = ttk.Entry(pr_box, textvariable=self.pw_var, show="•", width=28)
        self.pw_entry.grid(row=1, column=1, sticky="ew", padx=(6, 12), pady=(8, 2))

        self.pw_confirm_lbl = ttk.Label(pr_box, text="Confirm password:")
        self.pw_confirm_lbl.grid(row=1, column=2, sticky="w", pady=(8, 2))
        self.pw_confirm_entry = ttk.Entry(pr_box, textvariable=self.pw_confirm_var, show="•", width=28)
        self.pw_confirm_entry.grid(row=1, column=3, sticky="ew", padx=(6, 8), pady=(8, 2))

        self.btn_show_pw = ttk.Checkbutton(
            pr_box, text="Show", variable=self.show_pw_var, command=self._toggle_pw_visibility)
        self.btn_show_pw.grid(row=1, column=4, sticky="w", pady=(8, 2))

        self.level_lbl = ttk.Label(pr_box, text="Compression level:")
        self.level_lbl.grid(row=2, column=0, sticky="w", pady=(6, 2))
        self.level_cb = ttk.Combobox(pr_box, textvariable=self.level_var,
                                     values=list(COMPRESSION_LEVELS), state="readonly", width=14)
        self.level_cb.grid(row=2, column=1, sticky="w", padx=6, pady=(6, 2))

        self.pw_hint_label = ttk.Label(pr_box, text="", foreground="#666")
        self.pw_hint_label.grid(row=2, column=2, columnspan=3, sticky="w", padx=6, pady=(6, 2))

        self.pw_warn_label = ttk.Label(
            pr_box,
            text="⚠ No password recovery: if you lose the password, the archive cannot be opened.",
            foreground="#7a4a00")
        self.pw_warn_label.grid(row=3, column=0, columnspan=5, sticky="w", pady=(4, 0))

        # Run now
        r = ttk.LabelFrame(p, text="Run now", padding=10)
        r.pack(fill="x", pady=(8, 0))
        self.btn_run = ttk.Button(r, text="▶  Run Now", style="Big.TButton", command=self.run_now)
        self.btn_run.pack(side="left")
        self.btn_stop = ttk.Button(r, text="■  Stop", style="Big.TButton", command=self.stop_run, state="disabled")
        self.btn_stop.pack(side="left", padx=8)
        self.block_hint = ttk.Label(r, text="", foreground="#8f3232")
        self.block_hint.pack(side="left", padx=12)

        # Schedule
        s = ttk.LabelFrame(p, text="Schedule", padding=10)
        s.pack(fill="x", pady=(8, 0))
        ttk.Label(s, text="Date (YYYY-MM-DD):").grid(row=0, column=0, sticky="w")
        ttk.Entry(s, textvariable=self.date_var, width=12).grid(row=0, column=1, padx=6, sticky="w")
        ttk.Label(s, text="Time:").grid(row=0, column=2, padx=(14, 0), sticky="e")
        ttk.Spinbox(s, from_=0, to=23, wrap=True, width=4, format="%02.0f",
                    textvariable=self.hour_var).grid(row=0, column=3, padx=(6, 0))
        ttk.Label(s, text=":").grid(row=0, column=4)
        ttk.Spinbox(s, from_=0, to=59, wrap=True, width=4, format="%02.0f",
                    textvariable=self.min_var).grid(row=0, column=5)
        ttk.Label(s, text="(24-hour)").grid(row=0, column=6, padx=6)
        ttk.Label(s, text="Repeat:").grid(row=0, column=7, padx=(14, 0))
        ttk.Combobox(s, textvariable=self.repeat_var, values=list(REPEAT_DELTAS), state="readonly",
                     width=8).grid(row=0, column=8, padx=6)
        btns = ttk.Frame(s)
        btns.grid(row=1, column=0, columnspan=9, sticky="w", pady=(8, 0))
        self.btn_sched = ttk.Button(btns, text="🕒  Schedule", style="Big.TButton", command=self.schedule)
        self.btn_sched.pack(side="left")
        ttk.Button(btns, text="Cancel Schedule", style="Big.TButton", command=self.cancel_schedule).pack(
            side="left", padx=8)
        self.sched_label = ttk.Label(s, text="No transfer scheduled.", foreground="#555")
        self.sched_label.grid(row=2, column=0, columnspan=9, sticky="w", pady=(6, 0))

        # Progress & footer
        pr = ttk.Frame(p)
        pr.pack(fill="x", pady=(10, 0))
        self.progress = ttk.Progressbar(pr, mode="determinate")
        self.progress.pack(fill="x")
        self.status_label = ttk.Label(pr, text="Ready.", anchor="w")
        self.status_label.pack(fill="x", pady=(4, 0))

        self.warn_label = ttk.Label(p, text="", foreground=STATUS_STYLE[FAILED]["color"],
                                    wraplength=1000, justify="left")
        self.warn_label.pack(side="bottom", anchor="w")
        ttk.Label(p, text=f"Audit log: {LOG_FILE}", foreground="#777").pack(side="bottom", anchor="w")

    def _build_restore_tab(self, p):
        box = ttk.LabelFrame(p, text="Restore an encrypted archive (.7z)", padding=12)
        box.pack(fill="x")
        box.columnconfigure(1, weight=1)

        ttk.Label(box, text="Archive file (.7z):").grid(row=0, column=0, sticky="w", pady=5)
        ttk.Entry(box, textvariable=self.res_arc_var).grid(row=0, column=1, sticky="ew", padx=6)
        ttk.Button(box, text="Browse...", command=self._browse_archive).grid(row=0, column=2)

        ttk.Label(box, text="Password:").grid(row=1, column=0, sticky="w", pady=5)
        self.res_pw_entry = ttk.Entry(box, textvariable=self.res_pw_var, show="•")
        self.res_pw_entry.grid(row=1, column=1, sticky="ew", padx=6)
        ttk.Checkbutton(box, text="Show", variable=self.res_show_pw_var,
                        command=self._toggle_res_pw_visibility).grid(row=1, column=2, sticky="w")

        ttk.Label(box, text="Output folder:").grid(row=2, column=0, sticky="w", pady=5)
        ttk.Entry(box, textvariable=self.res_out_var).grid(row=2, column=1, sticky="ew", padx=6)
        ttk.Button(box, text="Browse...", command=lambda: self._browse_dir(self.res_out_var)).grid(row=2, column=2)

        act = ttk.Frame(p)
        act.pack(fill="x", pady=(12, 0))
        self.btn_restore = ttk.Button(act, text="🔓  Restore & Verify", style="Big.TButton",
                                      command=self.start_restore)
        self.btn_restore.pack(side="left")
        ttk.Label(
            act,
            text="The password is verified before anything is written to disk. Restores are recorded in the Audit Log.",
            foreground="#555"
        ).pack(side="left", padx=12)

        pr = ttk.Frame(p)
        pr.pack(fill="x", pady=(14, 0))
        self.res_progress = ttk.Progressbar(pr, mode="determinate")
        self.res_progress.pack(fill="x")
        self.res_status_label = ttk.Label(pr, text="Choose an archive and output folder to restore.", anchor="w")
        self.res_status_label.pack(fill="x", pady=(6, 0))

        ttk.Label(
            p,
            text="Tip: Archives created by this app are standard AES-256 7z files and can also be opened with 7-Zip.",
            foreground="#666"
        ).pack(anchor="w", pady=(16, 0))

    def _build_log_tab(self, p):
        self.summary_label = ttk.Label(p, text="No transfers have been run yet.", anchor="w",
                                       padding=(12, 9), background="#eef3f9", foreground="#1c2430")
        self.summary_label.pack(fill="x")

        bar = ttk.Frame(p)
        bar.pack(fill="x", pady=(10, 6))
        ttk.Label(bar, text="Show:").pack(side="left")
        cb = ttk.Combobox(bar, textvariable=self.show_var, state="readonly", width=16,
                          values=["All activity", "Run summaries", "File details", "Problems only"])
        cb.pack(side="left", padx=(4, 12))
        cb.bind("<<ComboboxSelected>>", lambda e: self.refresh_log())
        ttk.Label(bar, text="Search:").pack(side="left")
        ent = ttk.Entry(bar, textvariable=self.search_var, width=28)
        ent.pack(side="left", padx=(4, 4))
        ent.bind("<KeyRelease>", lambda e: self.refresh_log())
        ttk.Button(bar, text="Clear", width=6,
                   command=lambda: (self.search_var.set(""), self.refresh_log())).pack(side="left")
        self.count_label = ttk.Label(bar, text="", foreground="#777")
        self.count_label.pack(side="right")

        cols = ("when", "what", "status", "method", "by", "item", "from", "to", "size", "details")
        heads = {"when": "When", "what": "What Happened", "status": "Status", "method": "Method",
                 "by": "Triggered By", "item": "File / Folder", "from": "From", "to": "To",
                 "size": "Size", "details": "Details"}
        widths = {"when": 150, "what": 140, "status": 80, "method": 65, "by": 90, "item": 200,
                  "from": 190, "to": 190, "size": 75, "details": 480}
        wrap = ttk.Frame(p)
        wrap.pack(fill="both", expand=True)
        self.tree = ttk.Treeview(wrap, columns=cols, show="headings", selectmode="browse")
        for c in cols:
            self.tree.heading(c, text=heads[c])
            self.tree.column(c, width=widths[c], anchor="w", stretch=False)
        ys = ttk.Scrollbar(wrap, orient="vertical", command=self.tree.yview)
        xs = ttk.Scrollbar(wrap, orient="horizontal", command=self.tree.xview)
        self.tree.configure(yscrollcommand=ys.set, xscrollcommand=xs.set)
        self.tree.grid(row=0, column=0, sticky="nsew")
        ys.grid(row=0, column=1, sticky="ns")
        xs.grid(row=1, column=0, sticky="ew")
        wrap.rowconfigure(0, weight=1)
        wrap.columnconfigure(0, weight=1)
        for status, st in STATUS_STYLE.items():
            self.tree.tag_configure(status, background=st["tint"], foreground=st["fg"])
        self.tree.bind("<Double-1>", self._show_details)
        self.tree.bind("<Return>", self._show_details)

        b = ttk.Frame(p)
        b.pack(fill="x", pady=(8, 0))
        ttk.Button(b, text="Refresh", command=self.refresh_log).pack(side="left")
        ttk.Button(b, text="📄  Export Report (HTML)", command=self.export_report).pack(side="left", padx=6)
        ttk.Button(b, text="Open CSV (Excel)", command=lambda: self._open_path(LOG_FILE)).pack(side="left")
        ttk.Button(b, text="Open Folder", command=lambda: self._open_path(APP_DIR)).pack(side="left", padx=6)
        ttk.Label(b, text="Tip: double-click any row for full details · scroll right for more columns",
                  foreground="#777").pack(side="right")

    # ---------------- UI state & helpers ---------------- #
    def _browse_dir(self, var):
        folder = filedialog.askdirectory(initialdir=var.get() or os.path.expanduser("~"))
        if folder:
            var.set(os.path.normpath(folder))

    def _browse_archive(self):
        init = os.path.dirname(self.res_arc_var.get()) if self.res_arc_var.get() else (
            self.dst_var.get() or os.path.expanduser("~"))
        path = filedialog.askopenfilename(
            initialdir=init,
            title="Select encrypted archive",
            filetypes=[("7-Zip archives", "*.7z"), ("All files", "*.*")],
        )
        if path:
            self.res_arc_var.set(os.path.normpath(path))

    def _toggle_pw_visibility(self):
        ch = "" if self.show_pw_var.get() else "•"
        self.pw_entry.config(show=ch)
        self.pw_confirm_entry.config(show=ch)

    def _toggle_res_pw_visibility(self):
        self.res_pw_entry.config(show="" if self.res_show_pw_var.get() else "•")

    def _password_valid(self):
        """Return (ok, message)."""
        if not self.protect_var.get():
            return True, ""
        if not HAS_PY7ZR:
            return False, "py7zr is not installed (run: pip install py7zr)."
        pw = self.pw_var.get()
        confirm = self.pw_confirm_var.get()
        if len(pw) < MIN_PASSWORD_LEN:
            return False, f"Enter a password of at least {MIN_PASSWORD_LEN} characters."
        if pw != confirm:
            return False, "Passwords do not match."
        return True, ""

    def _update_protection_ui(self, *_):
        protected = self.protect_var.get()
        if protected:
            # Hide "If a file already exists" because every protected run writes a unique archive name
            self.conflict_lbl.grid_remove()
            self.conflict_cb.grid_remove()
            for w in (self.pw_entry, self.pw_confirm_entry, self.btn_show_pw, self.level_cb):
                w.config(state="readonly" if w is self.level_cb else "normal")
            hint, color, len_ok = password_strength(self.pw_var.get())
            if len_ok and self.pw_confirm_var.get() and self.pw_var.get() != self.pw_confirm_var.get():
                hint, color = "Passwords do not match.", "#8f3232"
            elif len_ok and not self.pw_confirm_var.get():
                hint, color = f"{hint} Confirm password to continue.", color
            self.pw_hint_label.config(text=hint, foreground=color)
        else:
            self.conflict_lbl.grid()
            self.conflict_cb.grid()
            for w in (self.pw_entry, self.pw_confirm_entry, self.btn_show_pw, self.level_cb):
                w.config(state="disabled")
            self.pw_hint_label.config(text="Protection is off (plain copy/move).", foreground="#666")

        pw_ok, block_msg = self._password_valid()
        can_run = (not self.running) and pw_ok
        self.btn_run.config(state="normal" if can_run else "disabled")
        self.btn_sched.config(state="normal" if pw_ok else "disabled")
        self.block_hint.config(text="" if pw_ok else block_msg)

    def _open_path(self, path):
        try:
            if sys.platform.startswith("win"):
                os.startfile(path)  # type: ignore[attr-defined]
            elif sys.platform == "darwin":
                subprocess.Popen(["open", path])
            else:
                subprocess.Popen(["xdg-open", path])
        except Exception as e:
            messagebox.showerror(APP_NAME, f"Could not open:\n{path}\n\n{e}")

    def _set_default_schedule_time(self):
        t = datetime.now() + timedelta(minutes=5)
        self.date_var.set(t.strftime("%Y-%m-%d"))
        self.hour_var.set(t.strftime("%H"))
        self.min_var.set(t.strftime("%M"))

    def _sync_log_context(self, *_):
        s, d = self.src_var.get().strip(), self.dst_var.get().strip()
        self.log.set_context(method_label(self.mode_var.get()),
                             os.path.normpath(s) if s else "", os.path.normpath(d) if d else "")

    def _current_job(self):
        s, d = self.src_var.get().strip(), self.dst_var.get().strip()
        return {
            "source": os.path.normpath(s) if s else "",
            "destination": os.path.normpath(d) if d else "",
            "mode": self.mode_var.get(),
            "conflict": CONFLICT_CHOICES[self.conflict_var.get()],
            "repeat": self.repeat_var.get(),
            "protect": bool(self.protect_var.get()),
            "level": self.level_var.get(),
        }

    def _set_busy(self, busy: bool):
        self.running = busy
        self.btn_stop.config(state="normal" if busy else "disabled")
        self._update_protection_ui()

    # ---------------- settings ---------------- #
    def _save_settings(self):
        pw_blob = None
        if self.next_run and self.job and self.job.get("protect") and self._sched_password:
            pw_blob = dpapi_encrypt(self._sched_password)  # Windows only; None elsewhere
        data = {
            "source": self.src_var.get(),
            "destination": self.dst_var.get(),
            "mode": self.mode_var.get(),
            "conflict": self.conflict_var.get(),
            "repeat": self.repeat_var.get(),
            "protect": bool(self.protect_var.get()),
            "level": self.level_var.get(),
            "password_dpapi": pw_blob,
            "job": self.job,
            "next_run": self.next_run.strftime("%Y-%m-%d %H:%M:%S") if self.next_run else None,
        }
        try:
            with open(SETTINGS_FILE, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2)
        except OSError:
            pass

    def _load_settings(self):
        try:
            with open(SETTINGS_FILE, "r", encoding="utf-8") as f:
                d = json.load(f)
        except (OSError, ValueError):
            self._update_sched_label()
            return
        self.src_var.set(d.get("source", ""))
        self.dst_var.set(d.get("destination", ""))
        self.mode_var.set(d.get("mode", "copy"))
        if d.get("conflict") in CONFLICT_CHOICES:
            self.conflict_var.set(d["conflict"])
        if d.get("repeat") in REPEAT_DELTAS:
            self.repeat_var.set(d["repeat"])
        if "protect" in d:
            self.protect_var.set(bool(d["protect"]))
        if d.get("level") in COMPRESSION_LEVELS:
            self.level_var.set(d["level"])

        job, nr = d.get("job"), d.get("next_run")
        if job and nr:
            try:
                nr_dt = datetime.strptime(nr, "%Y-%m-%d %H:%M:%S")
            except ValueError:
                nr_dt = None
            if nr_dt and nr_dt > datetime.now():
                self.job, self.next_run = job, nr_dt
                if job.get("protect"):
                    recovered = dpapi_decrypt(d.get("password_dpapi") or "")
                    if recovered:
                        self._sched_password = recovered
                    else:
                        self.status_label.config(
                            text="Scheduled protected job needs its password re-entered after restart "
                                 "(please click Schedule again).")
            elif nr_dt:
                self._missed = (job, nr_dt)
                self.status_label.config(
                    text=f"A scheduled transfer for {nr_dt.strftime(NICE_DT)} was missed "
                         f"(the program was closed).")
        self._update_sched_label()

    # ---------------- actions ---------------- #
    def run_now(self):
        if self.running:
            return
        pw_ok, pw_err = self._password_valid()
        if not pw_ok:
            messagebox.showerror(APP_NAME, pw_err)
            return
        job = self._current_job()
        err = validate_paths(job["source"], job["destination"])
        if err:
            messagebox.showerror(APP_NAME, err)
            return
        if job["mode"] == "move":
            note = ("Move will REMOVE originals from the source folder AFTER the encrypted archive "
                    "is created and verified.\n\nContinue?"
                    if job["protect"] else
                    "Move will REMOVE the files from the source folder.\n\nContinue?")
            if not messagebox.askyesno(APP_NAME, note):
                return
        self._save_settings()
        self._start(job, BY_RUN_NOW, self.pw_var.get() if job["protect"] else "")

    def stop_run(self):
        if self.running:
            self.cancel.set()
            self.status_label.config(text="Stopping after the current file...")

    def schedule(self):
        pw_ok, pw_err = self._password_valid()
        if not pw_ok:
            messagebox.showerror(APP_NAME, pw_err)
            return
        job = self._current_job()
        err = validate_paths(job["source"], job["destination"])
        if err:
            messagebox.showerror(APP_NAME, err)
            return
        try:
            when = datetime.strptime(
                f"{self.date_var.get().strip()} {int(self.hour_var.get()):02d}:{int(self.min_var.get()):02d}",
                DT_FORMAT)
        except ValueError:
            messagebox.showerror(APP_NAME, "Please enter a valid date (YYYY-MM-DD) and time.")
            return
        if when <= datetime.now():
            messagebox.showerror(APP_NAME, "The scheduled time must be in the future.")
            return
        if job["mode"] == "move" and not messagebox.askyesno(
                APP_NAME, "This job will MOVE (remove) files from the source folder when it runs.\n\nSchedule it?"):
            return

        self.job, self.next_run = job, when
        self._sched_password = self.pw_var.get() if job["protect"] else ""
        prot_note = f" Protected: 7z, AES-256 ({job['level']})." if job["protect"] else " Unprotected."
        self.log.write(EV_SCHED_SET, OK, trigger=BY_SCHEDULE, method=method_label(job["mode"]),
                       source=job["source"], destination=job["destination"],
                       details=f"Will run on {when.strftime(NICE_DT)}. Repeat: {job['repeat']}.{prot_note}")
        self._save_settings()
        self._update_sched_label()
        self.refresh_log()

    def cancel_schedule(self):
        if not self.next_run:
            messagebox.showinfo(APP_NAME, "There is no pending schedule.")
            return
        j = self.job or {}
        self.log.write(EV_SCHED_CANCEL, OK, trigger=BY_SCHEDULE, method=method_label(j.get("mode")),
                       source=j.get("source", ""), destination=j.get("destination", ""),
                       details=f"The transfer that was set for {self.next_run.strftime(NICE_DT)} "
                               f"was cancelled by the user.")
        self.job, self.next_run, self._sched_password = None, None, ""
        self._save_settings()
        self._update_sched_label()
        self.refresh_log()

    def _update_sched_label(self):
        if self.next_run and self.job:
            if self.job.get("protect"):
                tag = f"Protected ({self.job.get('level', 'Normal')})"
                if not self._sched_password:
                    tag += " — PASSWORD REQUIRED (re-schedule)"
            else:
                tag = "Plain"
            fg = "#8f3232" if (self.job.get("protect") and not self._sched_password) else "#0b5cad"
            self.sched_label.config(
                text=f"Next run: {self.next_run.strftime('%Y-%m-%d %I:%M %p')}  ·  "
                     f"{method_label(self.job['mode'])} ({tag})  ·  {self.job['repeat']}  ·  "
                     f"{self.job['source']}  →  {self.job['destination']}",
                foreground=fg)
        else:
            self.sched_label.config(text="No transfer scheduled.", foreground="#555")

    # ---------------- running transfers ---------------- #
    def _start(self, job, trigger, password=""):
        self.cancel.clear()
        self._set_busy(True)
        self.progress.config(value=0, maximum=1)
        self.status_label.config(text=f"Transfer started ({trigger})...")
        threading.Thread(target=self._worker, args=(job, trigger, password), daemon=True).start()

    def _worker(self, job, trigger, password):
        try:
            result = run_transfer(job, trigger, self.log,
                                  lambda d, t, n: self.q.put(("progress", d, t, n)),
                                  self.cancel, password=password)
        except Exception as e:
            self.log.write(EV_FINISH, FAILED, trigger=trigger, method=method_label(job.get("mode")),
                           source=job.get("source", ""), destination=job.get("destination", ""),
                           details=f"The transfer stopped because of an error. {explain_error(e)}")
            result = {"status": FAILED, "summary": explain_error(e)}
        self.q.put(("done", trigger, result))

    # ---------------- restore ---------------- #
    def start_restore(self):
        if self.restoring:
            return
        arc = self.res_arc_var.get().strip()
        pw = self.res_pw_var.get()
        out_dir = self.res_out_var.get().strip()
        if not arc or not os.path.isfile(arc):
            messagebox.showerror(APP_NAME, "Please choose an existing .7z archive file.")
            return
        if not pw:
            messagebox.showerror(APP_NAME, "Please enter the password for this archive.")
            return
        if not out_dir:
            messagebox.showerror(APP_NAME, "Please choose an output folder.")
            return

        self.restoring = True
        self.btn_restore.config(state="disabled")
        self.res_progress.config(value=0, maximum=1)
        self.res_status_label.config(text="Starting restore...")
        threading.Thread(target=self._restore_worker, args=(arc, pw, out_dir), daemon=True).start()

    def _restore_worker(self, arc, pw, out_dir):
        result = run_restore(arc, pw, out_dir, self.log,
                             lambda d, t, n: self.q.put(("res_progress", d, t, n)))
        self.q.put(("res_done", result))

    # ---------------- queue & scheduler tick ---------------- #
    def _poll_queue(self):
        try:
            while True:
                msg = self.q.get_nowait()
                kind = msg[0]
                if kind == "progress":
                    _, done, total, name = msg
                    self.progress.config(maximum=max(total, 1), value=done)
                    if name:
                        self.status_label.config(text=f"[{min(done + 1, max(total, 1))}/{max(total, 1)}] {name}")
                elif kind == "done":
                    _, trigger, result = msg
                    self._set_busy(False)
                    self.status_label.config(
                        text=f"{datetime.now().strftime('%I:%M:%S %p')}  ({trigger})  "
                             f"{result.get('status', '')} - {result.get('summary', '')}")
                    self.refresh_log()
                elif kind == "res_progress":
                    _, done, total, name = msg
                    self.res_progress.config(maximum=max(total, 1), value=done)
                    if name:
                        self.res_status_label.config(text=name)
                elif kind == "res_done":
                    _, result = msg
                    self.restoring = False
                    self.btn_restore.config(state="normal")
                    status, summary = result.get("status", ""), result.get("summary", "")
                    self.res_status_label.config(text=f"{status} - {summary}")
                    self.refresh_log()
                    if status == FAILED:
                        messagebox.showerror(APP_NAME, summary)
                    else:
                        messagebox.showinfo(APP_NAME, summary)
        except queue.Empty:
            pass
        self.after(150, self._poll_queue)

    def _tick(self):
        """Once a second: retry queued log writes, update warnings, check whether a run is due."""
        self.log.flush()
        if self.log.last_error:
            self.warn_label.config(
                text="⚠ The audit log can't be saved right now (is audit_log.csv open in Excel?). "
                     "Entries are queued and will be saved automatically once the file is closed.")
        else:
            self.warn_label.config(text="")
        if self.next_run and self.job:
            now = datetime.now()
            if now >= self.next_run:
                if not self.running:
                    self._fire_schedule(now)
            else:
                self._update_sched_label()
        self.after(1000, self._tick)

    def _fire_schedule(self, now):
        job = dict(self.job)
        pw = self._sched_password if job.get("protect") else ""
        delta = REPEAT_DELTAS.get(job.get("repeat", "Once"))
        if delta is None:
            self.job, self.next_run, self._sched_password = None, None, ""
        else:
            nxt = self.next_run + delta
            while nxt <= now:
                nxt += delta
            self.next_run = nxt
        self._save_settings()
        self._update_sched_label()
        self._start(job, BY_SCHEDULE, password=pw)

    # ---------------- audit log view ---------------- #
    def _row_matches(self, r, mode, q):
        what, status = r.get("What Happened", ""), r.get("Status", "")
        if mode == "Run summaries" and what not in (EV_FINISH, EV_ARC_RESTORED):
            return False
        if mode == "File details" and what not in FILE_EVENTS:
            return False
        if mode == "Problems only" and status not in PROBLEM_STATUSES:
            return False
        if q:
            blob = " ".join(str(v or "") for v in r.values()).lower()
            if q not in blob:
                return False
        return True

    def refresh_log(self):
        rows = self.log.read_all()
        self._update_summary(rows)

        for item in self.tree.get_children():
            self.tree.delete(item)
        self._row_cache.clear()

        mode, q = self.show_var.get(), self.search_var.get().strip().lower()
        matched = [r for r in rows if self._row_matches(r, mode, q)]
        shown = list(reversed(matched))[:2000]
        for i, r in enumerate(shown):
            status = r.get("Status", "")
            iid = str(i)
            self._row_cache[iid] = r
            self.tree.insert("", "end", iid=iid, tags=(status,) if status in STATUS_STYLE else (), values=(
                f"{r.get('Date', '')}  {r.get('Time', '')}", r.get("What Happened", ""), status,
                r.get("Method", ""), r.get("Triggered By", ""), r.get("File / Folder", ""),
                r.get("From", ""), r.get("To", ""), r.get("Size", ""), r.get("Details", "")))
        extra = "  (newest 2,000 shown)" if len(matched) > 2000 else ""
        self.count_label.config(text=f"Showing {len(shown)} of {len(rows)} entries{extra}")

    def _update_summary(self, rows):
        last = next((r for r in reversed(rows) if r.get("What Happened") == EV_FINISH), None)
        if not last:
            self.summary_label.config(text="No transfers have been run yet.",
                                      background="#eef3f9", foreground="#1c2430")
            return
        status = last.get("Status", "")
        st = STATUS_STYLE.get(status, DEFAULT_STYLE)
        icon = {OK: "✔", FAILED: "✖", STOPPED: "■", SKIPPED: "⚠"}.get(status, "ℹ")
        self.summary_label.config(
            text=f"{icon}  Last transfer: {last.get('Date')} {last.get('Time')}  ·  "
                 f"{last.get('Method')} via {last.get('Triggered By')}  ·  {status}\n"
                 f"    {last.get('Details')}",
            background=st["color"], foreground=st["text"])

    def _show_details(self, _event=None):
        sel = self.tree.selection()
        if not sel or sel[0] not in self._row_cache:
            return
        row = self._row_cache[sel[0]]
        win = tk.Toplevel(self)
        win.title("Log entry details")
        win.transient(self)
        win.resizable(True, False)
        frm = ttk.Frame(win, padding=14)
        frm.pack(fill="both", expand=True)
        frm.columnconfigure(1, weight=1)
        for i, field in enumerate(LOG_FIELDS):
            ttk.Label(frm, text=field + ":", font=("Segoe UI", 9, "bold")).grid(
                row=i, column=0, sticky="ne", padx=(0, 10), pady=2)
            var = tk.StringVar(value=row.get(field, "") or "")
            ttk.Entry(frm, textvariable=var, state="readonly", width=90).grid(row=i, column=1, sticky="ew", pady=2)

        def copy_all():
            self.clipboard_clear()
            self.clipboard_append("\n".join(f"{f}: {row.get(f, '') or ''}" for f in LOG_FIELDS))

        bb = ttk.Frame(frm)
        bb.grid(row=len(LOG_FIELDS), column=0, columnspan=2, sticky="e", pady=(10, 0))
        ttk.Button(bb, text="Copy details", command=copy_all).pack(side="left", padx=4)
        ttk.Button(bb, text="Close", command=win.destroy).pack(side="left")

    def export_report(self):
        rows = self.log.read_all()
        try:
            with open(REPORT_FILE, "w", encoding="utf-8") as f:
                f.write(build_report_html(rows, LOG_FILE, self.log.user, self.log.computer))
            webbrowser.open(Path(REPORT_FILE).as_uri())
        except OSError as e:
            messagebox.showerror(APP_NAME, f"Could not create the report:\n{e}")

    # ---------------- close ---------------- #
    def _on_close(self):
        if self.running and not messagebox.askyesno(
                APP_NAME, "A transfer is still running. Exit anyway?"):
            return
        if self.restoring and not messagebox.askyesno(
                APP_NAME, "A restore is still running. Exit anyway?"):
            return
        if self.next_run and not messagebox.askyesno(
                APP_NAME, "A transfer is scheduled, but it only runs while this program is open.\n\nExit anyway?"):
            return
        self._save_settings()
        self.log.write(EV_CLOSED, OK, details="The program was closed by the user.")
        self.destroy()


if __name__ == "__main__":
    App().mainloop()