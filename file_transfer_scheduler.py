"""
Scheduled File Transfer  (v1.4.5)
=================================
Copy or Move files/folders from a source folder to a destination folder,
either right now or at a scheduled date and time — with optional 7z AES-256
compression & encryption, Include/Exclude handling for existing encrypted
archives (.7z, .zip, .rar) with warnings & audit notes, a built-in Restore
tab, a Settings tab for a saved default password, weekly Audit Logs folders,
and styled daily + weekly Excel audit workbooks.

- Transfer methods : Copy or Move (protected 7z AES-256 archive or plain files)
- Run options      : Run Now, or Schedule (date + 12-hour time, optionally repeating)
- Restore          : Decrypt, extract, and verify 7z archives
- Settings         : Saved default Protection password (Windows DPAPI) & Audit Logs info
- Audit logs       : Audit Logs/<Week Span>/<Mon DD> - audit_log.xlsx (daily),
                     <Week Span> - audit_log.xlsx (weekly), HTML report, and raw_csv/
- Settings file    : settings.json - same folder as this program/.exe

Statuses used everywhere (CSV, Excel, app, report):
    OK (#70ad3e)   FAILED (#8f3232)   SKIPPED (amber)   STOPPED (grey)   — (neutral)

Note: scheduled jobs only run while the program is open.

Build the .exe (Windows):
    pip install py7zr openpyxl pyinstaller
    pyinstaller --clean --onefile --windowed --collect-all py7zr --name FileTransferScheduler file_transfer_scheduler.py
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
import struct
import subprocess
import sys
import threading
import time
import webbrowser
import zipfile
from datetime import date, datetime, timedelta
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

try:
    import openpyxl
    from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
    from openpyxl.utils import get_column_letter
    HAS_OPENPYXL = True
except ImportError:
    openpyxl = None
    Alignment = Border = Font = PatternFill = Side = None
    get_column_letter = None
    HAS_OPENPYXL = False

APP_NAME = "Scheduled File Transfer"
APP_VERSION = "1.4.5"
MIN_PASSWORD_LEN = 12


def app_dir() -> str:
    """Folder where the .exe (or the .py script) lives."""
    if getattr(sys, "frozen", False):
        return os.path.dirname(sys.executable)
    return os.path.dirname(os.path.abspath(__file__))


APP_DIR = app_dir()
AUDIT_LOGS_DIR = os.path.join(APP_DIR, "Audit Logs")
LEGACY_LOG_FILE = os.path.join(APP_DIR, "audit_log.csv")
LEGACY_REPORT_FILE = os.path.join(APP_DIR, "audit_report.html")
SETTINGS_FILE = os.path.join(APP_DIR, "settings.json")
ALL_WEEKS_LABEL = "All weeks"

# --------------------------------------------------------------------------- #
# Vocabulary (kept deliberately small and plain-English)
# --------------------------------------------------------------------------- #
LOG_FIELDS = ["User", "Computer", "Date", "Time", "What Happened", "Status", "Method",
              "Triggered By", "File / Folder", "From", "To", "Size", "Details", "Run #"]
BLANK = "—"  # shown where a column does not apply, so no cell is ever empty

# What Happened (EV_OPENED/EV_CLOSED retained as constants only; no longer logged)
EV_OPENED, EV_CLOSED = "Program opened", "Program closed"
EV_SCHED_SET, EV_SCHED_CANCEL, EV_SCHED_MISSED = "Schedule set", "Schedule cancelled", "Schedule missed"
EV_START, EV_FINISH = "Transfer started", "Transfer finished"
EV_COPY, EV_MOVE = "Copy file", "Move file"
EV_FOLDERS_REMOVED, EV_FOLDER_FAILED = "Empty folders removed", "Folder not created"
EV_ARC_CREATED = "Archive created"
EV_ARC_VERIFIED = "Archive verified"
EV_ARC_RESTORED = "Archive restored"
EV_DEF_PW_SAVED = "Default password updated"
EV_DEF_PW_CLEARED = "Default password cleared"

SEVENZ_SIGNATURE = b"7z\xbc\xaf\x27\x1c"
RAR4_SIGNATURE = b"Rar!\x1a\x07\x00"
RAR5_SIGNATURE = b"Rar!\x1a\x07\x01\x00"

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

# Password source choices
PW_MODE_DEFAULT = "default"
PW_MODE_CUSTOM = "custom"
PW_MODE_CHOICES = {
    "Use default password (from Settings)": PW_MODE_DEFAULT,
    "Set password for this transfer": PW_MODE_CUSTOM,
}
PW_MODE_LABELS = {v: k for k, v in PW_MODE_CHOICES.items()}

# Existing encrypted archive handling (.7z, .zip, .rar)
ENC_FILES_INCLUDE = "include"
ENC_FILES_EXCLUDE = "exclude"
ENC_FILES_CHOICES = {
    "Include (bundle inside new archive)": ENC_FILES_INCLUDE,
    "Exclude (skip & leave in source)": ENC_FILES_EXCLUDE,
}
ENC_FILES_LABELS = {v: k for k, v in ENC_FILES_CHOICES.items()}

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
# Weekly Audit Logs folder helpers (7-day inclusive spans)
# --------------------------------------------------------------------------- #
def week_span_for(target_date: date, anchor_date: date):
    """Return (week_start, week_end) for the inclusive 7-day span containing target_date."""
    week_idx = (target_date - anchor_date).days // 7
    start = anchor_date + timedelta(days=week_idx * 7)
    end = start + timedelta(days=6)
    return start, end


def format_week_folder_name(start: date, end: date) -> str:
    """Format a 7-day inclusive span cleanly across month and year boundaries."""
    s_mon = start.strftime("%b")
    e_mon = end.strftime("%b")
    if start.year == end.year and start.month == end.month:
        return f"{s_mon} {start.day} - {end.day}, {end.year}"
    if start.year == end.year:
        return f"{s_mon} {start.day} - {e_mon} {end.day}, {end.year}"
    return f"{s_mon} {start.day}, {start.year} - {e_mon} {end.day}, {end.year}"


def format_date_prefix(d: date) -> str:
    return f"{d.strftime('%b')} {d.day}"


def parse_week_folder_start(folder_name: str):
    """Extract the start date from a weekly folder name for chronological sorting."""
    m = re.match(r"^([A-Za-z]{3})\s+(\d{1,2}),\s+(\d{4})\s*-", folder_name)
    if m:
        try:
            return datetime.strptime(f"{m.group(1)} {m.group(2)} {m.group(3)}", "%b %d %Y").date()
        except ValueError:
            pass
    m = re.match(r"^([A-Za-z]{3})\s+(\d{1,2})\s*-.*,\s*(\d{4})$", folder_name)
    if m:
        try:
            return datetime.strptime(f"{m.group(1)} {m.group(2)} {m.group(3)}", "%b %d %Y").date()
        except ValueError:
            pass
    return None


def load_anchor_date_from_settings() -> date:
    """Read audit_week_anchor from settings.json if present; otherwise anchor to today."""
    try:
        with open(SETTINGS_FILE, "r", encoding="utf-8") as f:
            raw = json.load(f).get("audit_week_anchor")
        if raw:
            return datetime.strptime(raw, "%Y-%m-%d").date()
    except (OSError, ValueError, TypeError):
        pass
    return date.today()


# --------------------------------------------------------------------------- #
# Windows DPAPI (CurrentUser) for default & scheduled-job passwords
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
# Audit log (weekly rolling folders with daily & weekly Excel workbooks)
# --------------------------------------------------------------------------- #
class AuditLog:
    """Append-only daily CSV audit logs (stored under raw_csv/) with styled daily & weekly
    Excel (.xlsx) workbooks and weekly HTML reports grouped into 7-day rolling folders.
    - Active week folder : Audit Logs/<Mon D - D, YYYY>/
    - Daily Excel file   : <Mon D> - audit_log.xlsx
    - Weekly Excel file  : <Mon D - D, YYYY> - audit_log.xlsx
    - Weekly HTML report : <Mon D - D, YYYY> - audit_report.html
    - Raw daily CSV      : raw_csv/<Mon D> - audit_log.csv (append-only, never locked by .xlsx)"""

    def __init__(self, root_dir: str, anchor_date: date):
        self.root_dir = root_dir
        self.anchor_date = anchor_date
        self._lock = threading.Lock()
        self._pending = []  # list of (target_csv_path, row_dict)
        self.last_error = None
        try:
            self.user = getpass.getuser()
        except Exception:
            self.user = BLANK
        self.computer = platform.node() or BLANK

        self.current_day_date = None
        self.current_week_label = ""
        self.current_week_dir = ""
        self.path = ""
        self.daily_excel_path = ""
        self.report_path = ""

        with self._lock:
            self._ensure_current_period_locked(migrate_legacy=True)

    def set_context(self, method: str, source: str, destination: str):
        """No-op kept for compatibility; non-process events no longer inherit Method/From/To."""
        pass

    def _compute_period_paths(self, for_date: date):
        w_start, w_end = week_span_for(for_date, self.anchor_date)
        label = format_week_folder_name(w_start, w_end)
        day_prefix = format_date_prefix(for_date)
        w_dir = os.path.join(self.root_dir, label)
        raw_dir = os.path.join(w_dir, "raw_csv")
        csv_path = os.path.join(raw_dir, f"{day_prefix} - audit_log.csv")
        daily_xlsx_path = os.path.join(w_dir, f"{day_prefix} - audit_log.xlsx")
        rep_path = os.path.join(w_dir, f"{label} - audit_report.html")
        return label, w_dir, raw_dir, csv_path, daily_xlsx_path, rep_path

    def _ensure_current_period_locked(self, migrate_legacy: bool = False) -> bool:
        """Ensure today's weekly folder, raw_csv subfolder, and active paths exist."""
        today = date.today()
        label, w_dir, raw_dir, csv_path, daily_xlsx_path, rep_path = self._compute_period_paths(today)
        changed = (today != self.current_day_date) or (label != self.current_week_label)
        if not changed and os.path.isdir(raw_dir):
            return False
        os.makedirs(raw_dir, exist_ok=True)
        self.current_day_date = today
        self.current_week_label = label
        self.current_week_dir = w_dir
        self.path = csv_path
        self.daily_excel_path = daily_xlsx_path
        self.report_path = rep_path

        self._migrate_week_csvs_locked(w_dir, raw_dir)
        if migrate_legacy:
            self._migrate_legacy_root_files_locked()
        for existing_csv in self._csv_files_in_dir(w_dir):
            self._archive_old_format(existing_csv)
        return changed

    def _migrate_week_csvs_locked(self, w_dir: str, raw_dir: str):
        """Move any existing daily .csv files in the week folder into raw_csv/ so only styled .xlsx files sit on top."""
        try:
            for name in os.listdir(w_dir):
                if name.lower().endswith(".csv"):
                    src = os.path.join(w_dir, name)
                    dst = os.path.join(raw_dir, name)
                    if os.path.isfile(src) and not os.path.exists(dst):
                        shutil.move(src, dst)
        except OSError:
            pass

    def _migrate_legacy_root_files_locked(self):
        """One-time move of v1.3 root audit_log.csv / audit_report.html into the active weekly folder."""
        try:
            if os.path.isfile(LEGACY_LOG_FILE) and not os.path.exists(self.path):
                shutil.move(LEGACY_LOG_FILE, self.path)
        except OSError:
            pass
        try:
            if os.path.isfile(LEGACY_REPORT_FILE) and not os.path.exists(self.report_path):
                shutil.move(LEGACY_REPORT_FILE, self.report_path)
        except OSError:
            pass

    def _archive_old_format(self, csv_path: str):
        """Reorder existing CSVs in place if only column order changed; otherwise archive old formats."""
        try:
            if os.path.exists(csv_path) and os.path.getsize(csv_path) > 0:
                with open(csv_path, "r", newline="", encoding="utf-8-sig") as f:
                    header = next(csv.reader(f), [])
                if header == LOG_FIELDS:
                    return
                if set(header) == set(LOG_FIELDS) and len(header) == len(LOG_FIELDS):
                    with open(csv_path, "r", newline="", encoding="utf-8-sig") as f:
                        rows = list(csv.DictReader(f))
                    tmp = csv_path + ".tmp"
                    with open(tmp, "w", newline="", encoding="utf-8-sig") as f:
                        w = csv.DictWriter(f, fieldnames=LOG_FIELDS)
                        w.writeheader()
                        for r in rows:
                            w.writerow({k: r.get(k, BLANK) or BLANK for k in LOG_FIELDS})
                    os.replace(tmp, csv_path)
                    return
                base, ext = os.path.splitext(csv_path)
                stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
                os.replace(csv_path, f"{base}_old_{stamp}{ext}")
        except OSError:
            pass

    def check_rollover(self) -> bool:
        """Check if today rolled into a new day or 7-day week; returns True if rolled over."""
        with self._lock:
            return self._ensure_current_period_locked(migrate_legacy=False)

    def write(self, what, status=OK, run_id="", trigger=BY_PROGRAM, method="",
              item="", source="", destination="", size="", details=""):
        now = datetime.now()
        row = {
            "User": self.user,
            "Computer": self.computer,
            "Date": now.strftime("%Y-%m-%d"),
            "Time": now.strftime("%I:%M:%S %p"),
            "What Happened": what,
            "Status": status,
            "Method": method,
            "Triggered By": trigger or BY_PROGRAM,
            "File / Folder": item,
            "From": source,
            "To": destination,
            "Size": size,
            "Details": details,
            "Run #": run_id,
        }
        for k in LOG_FIELDS:           # guarantee no empty cells
            if not str(row.get(k) or "").strip():
                row[k] = BLANK
        with self._lock:
            self._ensure_current_period_locked()
            self._pending.append((self.path, row))
            self._flush_locked()

    def flush(self) -> bool:
        """Flush queued writes and check for daily/weekly rollover. Returns True if period rolled over."""
        with self._lock:
            rolled = self._ensure_current_period_locked()
            self._flush_locked()
            return rolled

    def _flush_locked(self):
        if not self._pending:
            self.last_error = None
            return
        grouped = {}
        order = []
        for path, row in self._pending:
            if path not in grouped:
                grouped[path] = []
                order.append(path)
            grouped[path].append(row)

        remaining = []
        last_err = None
        for path in order:
            batch = grouped[path]
            try:
                os.makedirs(os.path.dirname(path), exist_ok=True)
                new_file = not os.path.exists(path) or os.path.getsize(path) == 0
                with open(path, "a", newline="", encoding="utf-8-sig") as f:
                    w = csv.DictWriter(f, fieldnames=LOG_FIELDS)
                    if new_file:
                        w.writeheader()
                    w.writerows(batch)
            except OSError as e:
                last_err = str(e)
                for row in batch:
                    remaining.append((path, row))
        self._pending = remaining
        self.last_error = last_err

    def list_weeks(self):
        """Return week folder labels sorted newest-first."""
        with self._lock:
            self._ensure_current_period_locked()
            return self.list_weeks_unlocked()

    def _csv_sort_key(self, week_dir: str, full_path: str):
        """Sort daily CSVs chronologically across single-digit days and month/year boundaries."""
        filename = os.path.basename(full_path)
        m = re.match(r"^([A-Za-z]{3})\s+(\d{1,2})\s*-", filename)
        if m:
            mon_low, day_num = m.group(1).lower(), int(m.group(2))
            w_start = parse_week_folder_start(os.path.basename(week_dir))
            if w_start is not None:
                for offset in range(7):
                    cand = w_start + timedelta(days=offset)
                    if cand.strftime("%b").lower() == mon_low and cand.day == day_num:
                        return (1, cand.toordinal(), filename)
            try:
                ref_year = w_start.year if w_start else date.today().year
                d = datetime.strptime(f"{m.group(1)} {day_num} {ref_year}", "%b %d %Y").date()
                return (1, d.toordinal(), filename)
            except ValueError:
                pass
        try:
            return (0, int(os.path.getmtime(full_path)), filename)
        except OSError:
            return (0, 0, filename)

    def _csv_files_in_dir(self, week_dir: str):
        """Find daily CSVs in raw_csv/ (and directly in week_dir for any un-migrated older weeks)."""
        if not os.path.isdir(week_dir):
            return []
        found = []
        seen_names = set()
        for search_dir in (os.path.join(week_dir, "raw_csv"), week_dir):
            if not os.path.isdir(search_dir):
                continue
            try:
                for name in os.listdir(search_dir):
                    low = name.lower()
                    if low.endswith(".csv") and "_old_" not in low and low not in seen_names:
                        seen_names.add(low)
                        found.append(os.path.join(search_dir, name))
            except OSError:
                pass
        found.sort(key=lambda p: self._csv_sort_key(week_dir, p))
        return found

    def get_week_dir(self, week_label: str) -> str:
        if not week_label or week_label == ALL_WEEKS_LABEL:
            return self.root_dir
        return os.path.join(self.root_dir, week_label)

    def get_week_csv_path(self, week_label: str) -> str:
        """Return today's raw CSV for the active week (if present), or the latest daily CSV for a week."""
        if not week_label or week_label == ALL_WEEKS_LABEL:
            return self.path
        w_dir = os.path.join(self.root_dir, week_label)
        if week_label == self.current_week_label and os.path.isfile(self.path):
            return self.path
        csvs = self._csv_files_in_dir(w_dir)
        if csvs:
            return csvs[-1]
        if week_label == self.current_week_label:
            return self.path
        d = parse_week_folder_start(week_label)
        prefix = format_date_prefix(d) if d else week_label
        return os.path.join(w_dir, "raw_csv", f"{prefix} - audit_log.csv")

    def get_week_report_path(self, week_label: str) -> str:
        if not week_label or week_label == ALL_WEEKS_LABEL:
            return os.path.join(self.root_dir, "audit_report_all.html")
        if week_label == self.current_week_label:
            return self.report_path
        w_dir = os.path.join(self.root_dir, week_label)
        return os.path.join(w_dir, f"{week_label} - audit_report.html")

    def get_week_excel_path(self, week_label: str) -> str:
        if not week_label or week_label == ALL_WEEKS_LABEL:
            return os.path.join(self.root_dir, "audit_log_all.xlsx")
        w_dir = os.path.join(self.root_dir, week_label)
        return os.path.join(w_dir, f"{week_label} - audit_log.xlsx")

    def get_daily_excel_path_for_csv(self, csv_path: str) -> str:
        """Map raw_csv/<Mon D> - audit_log.csv -> <Week Folder>/<Mon D> - audit_log.xlsx."""
        parent = os.path.dirname(csv_path)
        w_dir = os.path.dirname(parent) if os.path.basename(parent).lower() == "raw_csv" else parent
        stem = os.path.splitext(os.path.basename(csv_path))[0]
        return os.path.join(w_dir, f"{stem}.xlsx")

    def read_day(self, csv_path: str = ""):
        """Read all rows for a single daily CSV plus any queued writes for that day."""
        target = csv_path or self.path
        target_norm = os.path.normcase(os.path.abspath(target))
        rows = []
        with self._lock:
            rows.extend(self._read_csv_file(target))
            for p, r in self._pending:
                if os.path.normcase(os.path.abspath(p)) == target_norm:
                    rows.append(dict(r))
        return rows

    def export_daily_excel(self, csv_path: str = ""):
        """Generate/refresh a styled daily .xlsx workbook. Skips creating empty files."""
        if not HAS_OPENPYXL:
            return False, "The openpyxl library is not installed (run: pip install openpyxl)."
        self.flush()
        target_csv = csv_path or self.path
        rows = self.read_day(target_csv)
        if not rows:
            return False, "No audit entries recorded for this day yet."
        xlsx_path = self.get_daily_excel_path_for_csv(target_csv)
        ok, err = build_audit_excel(rows, xlsx_path)
        return (True, xlsx_path) if ok else (False, err)

    def export_excel(self, week_label: str = "", include_daily: bool = True):
        """Generate/refresh the styled weekly .xlsx (and optionally every daily .xlsx in that week)."""
        if not HAS_OPENPYXL:
            return False, "The openpyxl library is not installed (run: pip install openpyxl)."
        self.flush()
        target_week = week_label or self.current_week_label

        if include_daily and target_week != ALL_WEEKS_LABEL:
            w_dir = os.path.join(self.root_dir, target_week)
            for csv_path in self._csv_files_in_dir(w_dir):
                day_rows = self.read_day(csv_path)
                if day_rows:
                    build_audit_excel(day_rows, self.get_daily_excel_path_for_csv(csv_path))

        rows = self.read_week(target_week)
        if not rows:
            return False, f"No audit entries recorded for {target_week} yet."
        xlsx_path = self.get_week_excel_path(target_week)
        ok, err = build_audit_excel(rows, xlsx_path)
        return (True, xlsx_path) if ok else (False, err)

    def _read_csv_file(self, path: str):
        try:
            with open(path, "r", newline="", encoding="utf-8-sig") as f:
                return list(csv.DictReader(f))
        except OSError:
            return []

    def read_week(self, week_label: str = ""):
        """Read all daily CSV rows for a single week folder or ALL_WEEKS_LABEL (chronological)."""
        if not week_label:
            week_label = self.current_week_label
        rows = []
        with self._lock:
            if week_label == ALL_WEEKS_LABEL:
                weeks_old_to_new = list(reversed(self.list_weeks_unlocked()))
                for w in weeks_old_to_new:
                    for csv_path in self._csv_files_in_dir(os.path.join(self.root_dir, w)):
                        rows.extend(self._read_csv_file(csv_path))
                rows.extend(dict(r) for _, r in self._pending)
            else:
                w_dir = os.path.normcase(os.path.abspath(os.path.join(self.root_dir, week_label)))
                raw_dir = os.path.normcase(os.path.abspath(os.path.join(w_dir, "raw_csv")))
                for csv_path in self._csv_files_in_dir(os.path.join(self.root_dir, week_label)):
                    rows.extend(self._read_csv_file(csv_path))
                for p, r in self._pending:
                    if os.path.normcase(os.path.abspath(os.path.dirname(p))) in (w_dir, raw_dir):
                        rows.append(dict(r))
        return rows

    def list_weeks_unlocked(self):
        active = self.current_week_label
        items = []
        seen = set()
        if os.path.isdir(self.root_dir):
            try:
                for name in os.listdir(self.root_dir):
                    full = os.path.join(self.root_dir, name)
                    if not os.path.isdir(full):
                        continue
                    seen.add(name)
                    d = parse_week_folder_start(name)
                    if d is not None:
                        sort_key = (1, d.toordinal(), name)
                    else:
                        try:
                            sort_key = (0, int(os.path.getmtime(full)), name)
                        except OSError:
                            sort_key = (0, 0, name)
                    items.append((sort_key, name))
            except OSError:
                pass
        if active and active not in seen:
            d = parse_week_folder_start(active)
            items.append(((1, d.toordinal(), active) if d else (0, 0, active), active))
        items.sort(key=lambda x: x[0], reverse=True)
        return [name for _, name in items]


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


def _read_rar5_vint(stream):
    """Decode a RAR5 variable-length integer from a binary stream."""
    val, shift = 0, 0
    for _ in range(10):
        b = stream.read(1)
        if not b:
            return 0, False
        byte = b[0]
        val |= (byte & 0x7F) << shift
        if not (byte & 0x80):
            return val, True
        shift += 7
    return 0, False


def _read_rar5_vint_buf(buf: bytes, pos: int):
    """Decode a RAR5 variable-length integer from a bytes buffer."""
    val, shift, n = 0, 0, len(buf)
    for _ in range(10):
        if pos >= n:
            return 0, pos, False
        byte = buf[pos]
        pos += 1
        val |= (byte & 0x7F) << shift
        if not (byte & 0x80):
            return val, pos, True
        shift += 7
    return 0, pos, False


def _is_encrypted_7z(path: str) -> bool:
    """Return True if path is a valid 7z archive that requires a password."""
    try:
        with open(path, "rb") as f:
            if f.read(len(SEVENZ_SIGNATURE)) != SEVENZ_SIGNATURE:
                return False
    except OSError:
        return False
    if not HAS_PY7ZR:
        return False
    try:
        with py7zr.SevenZipFile(path, mode="r") as z:
            return bool(z.needs_password())
    except Exception as e:
        return "password" in type(e).__name__.lower() or "password" in str(e).lower()


def _is_encrypted_zip(path: str) -> bool:
    """Return True if path is a ZIP archive containing at least one encrypted entry."""
    try:
        with zipfile.ZipFile(path, "r") as zf:
            return any(bool(info.flag_bits & 0x1) for info in zf.infolist())
    except (OSError, zipfile.BadZipFile):
        return False


def _is_encrypted_rar(path: str) -> bool:
    """Return True if path is a RAR4 or RAR5 archive with encrypted headers or files."""
    try:
        with open(path, "rb") as f:
            sig = f.read(8)
            if sig == RAR5_SIGNATURE:
                for _ in range(5000):
                    if len(f.read(4)) < 4:
                        break
                    head_size, ok = _read_rar5_vint(f)
                    if not ok or head_size == 0:
                        break
                    header_end = f.tell() + head_size
                    head_type, ok = _read_rar5_vint(f)
                    if not ok:
                        break
                    if head_type == 4:  # Archive encryption header (-hp)
                        return True
                    head_flags, ok = _read_rar5_vint(f)
                    if not ok:
                        break
                    extra_size = 0
                    if head_flags & 0x0001:
                        extra_size, ok = _read_rar5_vint(f)
                        if not ok:
                            break
                    data_size = 0
                    if head_flags & 0x0002:
                        data_size, ok = _read_rar5_vint(f)
                        if not ok:
                            break
                    if head_type == 2 and 0 < extra_size <= head_size:
                        f.seek(header_end - extra_size)
                        extra = f.read(extra_size)
                        pos = 0
                        while pos < len(extra):
                            rec_size, pos, ok = _read_rar5_vint_buf(extra, pos)
                            if not ok or rec_size == 0:
                                break
                            rec_end = pos + rec_size
                            rec_type, pos, ok = _read_rar5_vint_buf(extra, pos)
                            if not ok:
                                break
                            if rec_type == 0x01:  # File encryption record (-p)
                                return True
                            pos = rec_end
                    if head_type == 5:  # End of archive
                        break
                    f.seek(header_end + data_size)
            elif sig[:7] == RAR4_SIGNATURE:
                f.seek(7)
                for _ in range(5000):
                    block_start = f.tell()
                    hdr = f.read(7)
                    if len(hdr) < 7:
                        break
                    _crc, htype, hflags, hsize = struct.unpack("<HBHH", hdr)
                    if hsize < 7:
                        break
                    if htype == 0x73 and (hflags & 0x0080):  # Encrypted headers (-hp)
                        return True
                    if htype == 0x74 and (hflags & 0x0004):  # Encrypted file (-p)
                        return True
                    if htype == 0x7B:  # End of archive
                        break
                    add_size = 0
                    if htype == 0x74 or (hflags & 0x8000):
                        sz_raw = f.read(4)
                        if len(sz_raw) < 4:
                            break
                        add_size = struct.unpack("<I", sz_raw)[0]
                        if htype == 0x74 and (hflags & 0x0100) and hsize >= 36:
                            f.seek(block_start + 32)
                            hi_raw = f.read(4)
                            if len(hi_raw) == 4:
                                add_size |= struct.unpack("<I", hi_raw)[0] << 32
                    f.seek(block_start + hsize + add_size)
    except OSError:
        return False
    return False


def get_encrypted_archive_type(path: str) -> str:
    """Return '.7z', '.zip', or '.rar' if path is a password-protected archive, else ''."""
    low = path.lower()
    if low.endswith(".7z") and _is_encrypted_7z(path):
        return ".7z"
    if low.endswith(".zip") and _is_encrypted_zip(path):
        return ".zip"
    if low.endswith(".rar") and _is_encrypted_rar(path):
        return ".rar"
    return ""


def _find_encrypted_archives(src: str):
    """Return relative paths of existing password-protected .7z/.zip/.rar archives inside src."""
    found = []
    for root, _dnames, fnames in os.walk(src):
        rel_root = os.path.relpath(root, src)
        for name in fnames:
            rel = name if rel_root == "." else os.path.join(rel_root, name)
            if get_encrypted_archive_type(os.path.join(src, rel)):
                found.append(rel)
    return found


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
    if isinstance(e, TypeError) and "unknown field" in msg:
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
    exclude_encrypted = (job.get("encrypted_files", ENC_FILES_INCLUDE) == ENC_FILES_EXCLUDE)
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

    enc_policy_note = ", excluding encrypted archives" if exclude_encrypted else ""
    if len(files) == 0:
        w(EV_START, OK,
          details=f"Found 0 files to {verb} (protected 7z, AES-256, {level} compression{enc_policy_note} · v{APP_VERSION}).")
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
              f"(7z, AES-256, {level} compression{enc_policy_note} · v{APP_VERSION}).")

    filters = [
        {"id": py7zr.FILTER_LZMA2, "preset": COMPRESSION_LEVELS[level]},
        {"id": py7zr.FILTER_CRYPTO_AES256_SHA256},
    ]

    added_files = []  # list of (rel, full_src_path, size)
    total_orig_bytes = 0
    nested_enc_count = 0
    excluded_enc_count = 0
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
                    enc_ext = get_encrypted_archive_type(s_path)
                    if enc_ext and exclude_encrypted:
                        result["skipped"] += 1
                        excluded_enc_count += 1
                        w(file_event, SKIPPED, rel, fmt_size(size),
                          f"Excluded by Protection setting (encrypted {enc_ext} archive); "
                          "left untouched in the source folder.")
                        continue
                    arc_entry = rel.replace(os.sep, "/")
                    z.write(s_path, arcname=arc_entry)
                    added_files.append((rel, s_path, size))
                    total_orig_bytes += size
                    if enc_ext:
                        nested_enc_count += 1
                        copy_note = (f"Added to the encrypted archive "
                                     f"(existing encrypted {enc_ext} — retains its original password).")
                    else:
                        copy_note = "Added to the encrypted archive."
                    w(EV_COPY, OK, rel, fmt_size(size), copy_note)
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

    # All files in source were excluded encrypted archives -> finish cleanly without creating an empty archive
    if not added_files and excluded_enc_count > 0 and result["failed"] == 0:
        _safe_remove(part_path)
        on_progress(len(files), len(files), "")
        summary = (f"No new archive created — all {excluded_enc_count} encrypted archive"
                   f"{'' if excluded_enc_count == 1 else 's'} were excluded and left in the source folder.")
        w(EV_FINISH, OK, size="0 B", details=summary)
        result.update(status=OK, summary=summary)
        return result

    if not added_files:
        _safe_remove(part_path)
        on_progress(len(files), len(files), "")
        msg = "No readable files could be added to the archive. Originals were left untouched."
        w(EV_ARC_CREATED, FAILED, arc_name, BLANK, msg)
        w(EV_FINISH, FAILED, size="0 B", details=msg)
        result["failed"] += 1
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
    if excluded_enc_count:
        summary += (f" Excluded {excluded_enc_count} encrypted archive"
                    f"{'' if excluded_enc_count == 1 else 's'} (left in source).")
    if nested_enc_count:
        summary += (f" Includes {nested_enc_count} existing encrypted archive"
                    f"{'' if nested_enc_count == 1 else 's'} (each keeps its original password).")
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

    w(EV_START, OK,
      details=f"Found {n_files(len(files))} to {verb}. "
              f"If a file already exists: {CONFLICT_WORDS.get(conflict, conflict)} (v{APP_VERSION}).")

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
# Excel (.xlsx) formatted audit workbook
# --------------------------------------------------------------------------- #
EXCEL_ROW_STYLE = {
    OK:      {"fill": "EEF6E7", "fg": "1C2430", "status_fg": "14290A"},
    FAILED:  {"fill": "F6E6E6", "fg": "8F3232", "status_fg": "8F3232"},
    SKIPPED: {"fill": "FDF4DE", "fg": "7A4A00", "status_fg": "7A4A00"},
    STOPPED: {"fill": "ECEFF3", "fg": "4A5668", "status_fg": "4A5668"},
}
EXCEL_WRAP_COLS = {"File / Folder", "From", "To", "Details"}


def build_audit_excel(rows, xlsx_path: str):
    """Build a styled, auto-filtered, newest-first Excel audit workbook atomically.
    Returns (ok, error_message)."""
    if not HAS_OPENPYXL or openpyxl is None or get_column_letter is None:
        return False, "The openpyxl library is not installed (run: pip install openpyxl)."

    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = "Audit Log"

    thin = Side(style="thin", color="000000")
    border = Border(left=thin, right=thin, top=thin, bottom=thin)
    header_fill = PatternFill(start_color="4472C4", end_color="4472C4", fill_type="solid")
    header_font = Font(name="Calibri", size=11, bold=True, color="FFFFFF")
    header_align = Alignment(horizontal="center", vertical="center")

    # Row 1: styled uppercase headers (USER and COMPUTER first)
    ws.append([col.upper() for col in LOG_FIELDS])
    ws.row_dimensions[1].height = 26
    for col_idx in range(1, len(LOG_FIELDS) + 1):
        cell = ws.cell(row=1, column=col_idx)
        cell.fill = header_fill
        cell.font = header_font
        cell.alignment = header_align
        cell.border = border

    # Newest first, each row coloured by Status (neutral white if Status is '—')
    fill_cache = {k: PatternFill(start_color=v["fill"], end_color=v["fill"], fill_type="solid")
                  for k, v in EXCEL_ROW_STYLE.items()}
    font_cache = {k: Font(name="Calibri", size=10, color=v["fg"])
                  for k, v in EXCEL_ROW_STYLE.items()}
    status_font_cache = {k: Font(name="Calibri", size=10, bold=True, color=v["status_fg"])
                         for k, v in EXCEL_ROW_STYLE.items()}
    default_font = Font(name="Calibri", size=10, color="1C2430")
    align_left = Alignment(horizontal="left", vertical="center", wrap_text=False)
    align_wrap = Alignment(horizontal="left", vertical="center", wrap_text=True)
    align_center = Alignment(horizontal="center", vertical="center", wrap_text=False)

    col_widths = [len(col) + 6 for col in LOG_FIELDS]  # extra room so AutoFilter arrows don't clip headers

    sorted_rows = list(reversed(rows))
    for r_idx, row in enumerate(sorted_rows, start=2):
        status = (row.get("Status") or "").strip().upper()
        row_fill = fill_cache.get(status)
        row_font = font_cache.get(status, default_font)
        st_font = status_font_cache.get(status, default_font)

        for c_idx, field in enumerate(LOG_FIELDS, start=1):
            val = row.get(field, BLANK) or BLANK
            cell = ws.cell(row=r_idx, column=c_idx, value=val)
            cell.border = border
            if row_fill is not None:
                cell.fill = row_fill
            cell.font = st_font if field == "Status" else row_font
            if field in ("Status", "Method", "Size"):
                cell.alignment = align_center
            elif field in EXCEL_WRAP_COLS:
                cell.alignment = align_wrap
            else:
                cell.alignment = align_left

            cap = 52 if field in EXCEL_WRAP_COLS else 28
            col_widths[c_idx - 1] = min(cap, max(col_widths[c_idx - 1], len(str(val)) + 3))

    for c_idx, width in enumerate(col_widths, start=1):
        ws.column_dimensions[get_column_letter(c_idx)].width = width

    # Freeze the header row + sort/filter dropdowns on every column
    ws.freeze_panes = "A2"
    last_col = get_column_letter(len(LOG_FIELDS))
    last_row = max(len(sorted_rows) + 1, 1)
    ws.auto_filter.ref = f"A1:{last_col}{last_row}"

    tmp_path = xlsx_path + ".tmp.xlsx"
    try:
        os.makedirs(os.path.dirname(xlsx_path), exist_ok=True)
        wb.save(tmp_path)
        os.replace(tmp_path, xlsx_path)
        return True, ""
    except PermissionError:
        _safe_remove(tmp_path)
        return False, (f"Could not update '{os.path.basename(xlsx_path)}' because it is open in Excel. "
                       "Close Excel and try again.")
    except OSError as e:
        _safe_remove(tmp_path)
        return False, f"Could not save Excel workbook: {e}"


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


def build_report_html(rows, log_path, user, computer, week_label="") -> str:
    esc = lambda s: html.escape(str(s if s is not None else ""))
    g = lambda r, k: (r.get(k) or "")
    badge = lambda st: esc(BLANK) if st in ("", BLANK) else f'<span class="badge {_sk(st)}">{esc(st)}</span>'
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

    def table(items, cols,
              nowrap=("User", "Computer", "Date", "Time", "Status", "Size", "Method", "Triggered By", "Run #")):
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

    period_txt = f"Period: {esc(week_label)} · " if week_label else ""
    parts = [
        "<!doctype html><html><head><meta charset='utf-8'><title>File Transfer Audit Report</title>"
        f"<style>{REPORT_CSS}</style></head><body><div class='wrap'>",
        "<h1>File Transfer Audit Report</h1>",
        f"<div class='sub'>{period_txt}Generated {datetime.now().strftime('%b %d, %Y at %I:%M %p')} · "
        f"App v{esc(APP_VERSION)} · by {esc(user)} on {esc(computer)} · Source: {esc(log_path)}</div>",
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
                     + table(shown, ["User", "Computer", "Date", "Time", "What Happened",
                                     "File / Folder", "From", "To", "Details"])
                     + "</div>")
        if len(attention) > len(shown):
            parts.append(f"<div class='muted'>…and {len(attention) - len(shown)} older items. "
                         "See the full audit table below.</div>")

    # ---- Transfer runs ----
    parts.append("<h2>Transfer runs (newest first)</h2>")
    if not order:
        parts.append("<div class='muted'>No transfers have been run in this period.</div>")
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
            f"<div><b>User</b><span>{esc(g(first, 'User'))}</span></div>"
            f"<div><b>Computer</b><span>{esc(g(first, 'Computer'))}</span></div>"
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

    # ---- Restore, schedule & settings activity ----
    parts.append("<h2>Restore, schedule &amp; settings activity (newest first)</h2>")
    if other:
        parts.append("<div class='card'>" + table(
            list(reversed(other)),
            ["User", "Computer", "Date", "Time", "What Happened", "Status", "Method",
             "Triggered By", "File / Folder", "From", "To", "Size", "Details"])
            + "</div>")
    else:
        parts.append("<div class='muted'>Nothing recorded in this period.</div>")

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
        self.geometry("1140x860")
        self.minsize(940, 780)

        self._audit_week_anchor = load_anchor_date_from_settings()
        self.log = AuditLog(AUDIT_LOGS_DIR, self._audit_week_anchor)
        self.q = queue.Queue()
        self.cancel = threading.Event()
        self.running = False
        self.restoring = False
        self.job = None               # frozen job config for pending schedule (never stores plaintext password)
        self.next_run = None          # datetime of the next scheduled run
        self._default_password = ""   # kept in memory; persisted via Windows DPAPI only
        self._sched_password = ""     # snapshot locked at Schedule time; persisted via Windows DPAPI only
        self._missed = None           # (job, when) of a schedule missed while the program was closed
        self._row_cache = {}

        # Transfer tab vars
        self.src_var = tk.StringVar()
        self.dst_var = tk.StringVar()
        self.mode_var = tk.StringVar(value="copy")
        self.conflict_var = tk.StringVar(value="Skip existing files")
        self.protect_var = tk.BooleanVar(value=True)
        self.pw_mode_var = tk.StringVar(value=PW_MODE_LABELS[PW_MODE_CUSTOM])
        self.level_var = tk.StringVar(value="Normal")
        self.enc_files_var = tk.StringVar(value=ENC_FILES_LABELS[ENC_FILES_INCLUDE])
        self.pw_var = tk.StringVar()
        self.pw_confirm_var = tk.StringVar()
        self.show_pw_var = tk.BooleanVar(value=False)
        self.date_var = tk.StringVar()
        self.hour_var = tk.StringVar()
        self.min_var = tk.StringVar()
        self.ampm_var = tk.StringVar(value="AM")
        self.repeat_var = tk.StringVar(value="Once")

        # Restore tab vars
        self.res_arc_var = tk.StringVar()
        self.res_use_def_var = tk.BooleanVar(value=False)
        self.res_pw_var = tk.StringVar()
        self.res_show_pw_var = tk.BooleanVar(value=False)
        self.res_out_var = tk.StringVar()

        # Audit log tab vars
        self.week_var = tk.StringVar(value=self.log.current_week_label)
        self.show_var = tk.StringVar(value="All activity")
        self.search_var = tk.StringVar()

        # Settings tab vars
        self.set_pw_var = tk.StringVar()
        self.set_pw_confirm_var = tk.StringVar()
        self.set_show_pw_var = tk.BooleanVar(value=False)

        self._build_ui()
        self._set_default_schedule_time()
        self._load_settings()

        # Wire live UI state updates
        for v in (self.protect_var, self.pw_mode_var, self.pw_var, self.pw_confirm_var):
            v.trace_add("write", self._update_protection_ui)
        for v in (self.set_pw_var, self.set_pw_confirm_var):
            v.trace_add("write", self._update_settings_pw_ui)
        self.res_use_def_var.trace_add("write", self._update_restore_pw_ui)

        self._update_settings_pw_ui()
        self._update_protection_ui()
        self._update_restore_pw_ui()
        self._update_storage_labels()

        # Persist initial audit_week_anchor if this is the first launch
        self._save_settings()

        if self._missed:
            job, when = self._missed
            self.log.write(EV_SCHED_MISSED, FAILED, trigger=BY_SCHEDULE, method=method_label(job.get("mode")),
                           source=job.get("source", ""), destination=job.get("destination", ""),
                           details=f"The program was closed at the scheduled time "
                                   f"({when.strftime(NICE_DT)}), so this transfer did not run.")
        self._refresh_week_choices(select_current=True)
        self.refresh_log()

        # Sync existing daily + weekly .xlsx files in background (skips creating empty files)
        threading.Thread(
            target=lambda: self._refresh_excel_quietly(include_all_days=True),
            daemon=True,
        ).start()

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

        self.nb = ttk.Notebook(self)
        self.nb.pack(fill="both", expand=True, padx=8, pady=8)
        self.tab_transfer = ttk.Frame(self.nb, padding=10)
        self.tab_restore = ttk.Frame(self.nb, padding=10)
        self.tab_log = ttk.Frame(self.nb, padding=10)
        self.tab_settings = ttk.Frame(self.nb, padding=10)
        self.nb.add(self.tab_transfer, text="  Transfer  ")
        self.nb.add(self.tab_restore, text="  Restore  ")
        self.nb.add(self.tab_log, text="  Audit Log  ")
        self.nb.add(self.tab_settings, text="  Settings  ")

        self._build_transfer_tab(self.tab_transfer)
        self._build_restore_tab(self.tab_restore)
        self._build_log_tab(self.tab_log)
        self._build_settings_tab(self.tab_settings)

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
        ).grid(row=0, column=0, columnspan=5, sticky="w")

        # Row 1: Password source dropdown + Compression level
        ttk.Label(pr_box, text="Password option:").grid(row=1, column=0, sticky="w", pady=(8, 2))
        self.pw_mode_cb = ttk.Combobox(
            pr_box, textvariable=self.pw_mode_var,
            values=list(PW_MODE_CHOICES), state="readonly", width=34)
        self.pw_mode_cb.grid(row=1, column=1, sticky="w", padx=(6, 12), pady=(8, 2))

        ttk.Label(pr_box, text="Compression level:").grid(row=1, column=2, sticky="w", pady=(8, 2))
        self.level_cb = ttk.Combobox(
            pr_box, textvariable=self.level_var,
            values=list(COMPRESSION_LEVELS), state="readonly", width=14)
        self.level_cb.grid(row=1, column=3, sticky="w", padx=6, pady=(8, 2))

        # Row 2: Existing encrypted archives handling
        ttk.Label(pr_box, text="Encrypted archives:").grid(row=2, column=0, sticky="w", pady=(6, 2))
        self.enc_files_cb = ttk.Combobox(
            pr_box, textvariable=self.enc_files_var,
            values=list(ENC_FILES_CHOICES), state="readonly", width=34)
        self.enc_files_cb.grid(row=2, column=1, sticky="w", padx=(6, 12), pady=(6, 2))
        ttk.Label(
            pr_box,
            text="Applies to password-protected .7z, .zip, and .rar files",
            foreground="#666"
        ).grid(row=2, column=2, columnspan=3, sticky="w", pady=(6, 2))

        # Row 3: Default password info bar (shown when "Use default password" is selected)
        self.def_pw_bar = ttk.Frame(pr_box)
        self.def_pw_bar.grid(row=3, column=0, columnspan=5, sticky="ew", pady=(8, 2))
        self.def_pw_status_lbl = ttk.Label(self.def_pw_bar, text="")
        self.def_pw_status_lbl.pack(side="left")
        self.btn_go_settings = ttk.Button(
            self.def_pw_bar, text="Open Settings...", command=self._go_to_settings)
        self.btn_go_settings.pack(side="left", padx=(12, 0))

        # Row 4: Custom password inputs (shown when "Set password for this transfer" is selected)
        self.custom_pw_frame = ttk.Frame(pr_box)
        self.custom_pw_frame.grid(row=4, column=0, columnspan=5, sticky="ew", pady=(6, 2))
        self.custom_pw_frame.columnconfigure(1, weight=1)
        self.custom_pw_frame.columnconfigure(3, weight=1)

        ttk.Label(self.custom_pw_frame, text="Password:").grid(row=0, column=0, sticky="w")
        self.pw_entry = ttk.Entry(self.custom_pw_frame, textvariable=self.pw_var, show="•", width=28)
        self.pw_entry.grid(row=0, column=1, sticky="ew", padx=(6, 12))

        ttk.Label(self.custom_pw_frame, text="Confirm password:").grid(row=0, column=2, sticky="w")
        self.pw_confirm_entry = ttk.Entry(
            self.custom_pw_frame, textvariable=self.pw_confirm_var, show="•", width=28)
        self.pw_confirm_entry.grid(row=0, column=3, sticky="ew", padx=(6, 8))

        self.btn_show_pw = ttk.Checkbutton(
            self.custom_pw_frame, text="Show", variable=self.show_pw_var,
            command=self._toggle_pw_visibility)
        self.btn_show_pw.grid(row=0, column=4, sticky="w")

        self.pw_hint_label = ttk.Label(self.custom_pw_frame, text="", foreground="#666")
        self.pw_hint_label.grid(row=1, column=0, columnspan=5, sticky="w", pady=(4, 0))

        # Row 5: No recovery warning
        self.pw_warn_label = ttk.Label(
            pr_box,
            text="⚠ No password recovery: if you lose the password, the archive cannot be opened.",
            foreground="#7a4a00")
        self.pw_warn_label.grid(row=5, column=0, columnspan=5, sticky="w", pady=(4, 0))

        # Run now
        r = ttk.LabelFrame(p, text="Run now", padding=10)
        r.pack(fill="x", pady=(8, 0))
        self.btn_run = ttk.Button(r, text="▶  Run Now", style="Big.TButton", command=self.run_now)
        self.btn_run.pack(side="left")
        self.btn_stop = ttk.Button(r, text="■  Stop", style="Big.TButton", command=self.stop_run, state="disabled")
        self.btn_stop.pack(side="left", padx=8)
        self.block_hint = ttk.Label(r, text="", foreground="#8f3232")
        self.block_hint.pack(side="left", padx=12)

        # Schedule (stacked Date / 12-hour Time / Repeat)
        s = ttk.LabelFrame(p, text="Schedule", padding=10)
        s.pack(fill="x", pady=(8, 0))
        s.columnconfigure(1, weight=1)

        ttk.Label(s, text="Date (YYYY-MM-DD):").grid(row=0, column=0, sticky="w", pady=3)
        ttk.Entry(s, textvariable=self.date_var, width=18).grid(
            row=0, column=1, padx=8, pady=3, sticky="w")

        ttk.Label(s, text="Time:").grid(row=1, column=0, sticky="w", pady=3)
        time_row = ttk.Frame(s)
        time_row.grid(row=1, column=1, padx=8, pady=3, sticky="w")
        ttk.Spinbox(time_row, from_=1, to=12, wrap=True, width=4, format="%02.0f",
                    textvariable=self.hour_var).pack(side="left")
        ttk.Label(time_row, text=":").pack(side="left", padx=2)
        ttk.Spinbox(time_row, from_=0, to=59, wrap=True, width=4, format="%02.0f",
                    textvariable=self.min_var).pack(side="left")
        ttk.Combobox(time_row, textvariable=self.ampm_var, values=["AM", "PM"],
                     state="readonly", width=4).pack(side="left", padx=(6, 0))
        ttk.Label(time_row, text="(12-hour)", foreground="#666").pack(side="left", padx=(6, 0))

        ttk.Label(s, text="Repeat:").grid(row=2, column=0, sticky="w", pady=3)
        ttk.Combobox(s, textvariable=self.repeat_var, values=list(REPEAT_DELTAS),
                     state="readonly", width=15).grid(
            row=2, column=1, padx=8, pady=3, sticky="w")

        btns = ttk.Frame(s)
        btns.grid(row=3, column=0, columnspan=2, sticky="w", pady=(8, 0))
        self.btn_sched = ttk.Button(btns, text="🕒  Schedule", style="Big.TButton", command=self.schedule)
        self.btn_sched.pack(side="left")
        ttk.Button(btns, text="Cancel Schedule", style="Big.TButton", command=self.cancel_schedule).pack(
            side="left", padx=8)
        self.sched_label = ttk.Label(s, text="No transfer scheduled.", foreground="#555")
        self.sched_label.grid(row=4, column=0, columnspan=2, sticky="w", pady=(6, 0))

        # Progress & footer
        pr = ttk.Frame(p)
        pr.pack(fill="x", pady=(10, 0))
        self.progress = ttk.Progressbar(pr, mode="determinate")
        self.progress.pack(fill="x")
        self.status_label = ttk.Label(pr, text="Ready.", anchor="w")
        self.status_label.pack(fill="x", pady=(4, 0))

        self.warn_label = ttk.Label(p, text="", foreground=STATUS_STYLE[FAILED]["color"],
                                    wraplength=1040, justify="left")
        self.warn_label.pack(side="bottom", anchor="w")
        self.footer_log_label = ttk.Label(p, text="", foreground="#777")
        self.footer_log_label.pack(side="bottom", anchor="w")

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
        self.res_show_cb = ttk.Checkbutton(
            box, text="Show", variable=self.res_show_pw_var,
            command=self._toggle_res_pw_visibility)
        self.res_show_cb.grid(row=1, column=2, sticky="w")

        self.res_use_def_cb = ttk.Checkbutton(
            box, text="Use saved default password (from Settings)",
            variable=self.res_use_def_var)
        self.res_use_def_cb.grid(row=2, column=1, sticky="w", padx=6, pady=(0, 4))

        ttk.Label(box, text="Output folder:").grid(row=3, column=0, sticky="w", pady=5)
        ttk.Entry(box, textvariable=self.res_out_var).grid(row=3, column=1, sticky="ew", padx=6)
        ttk.Button(box, text="Browse...", command=lambda: self._browse_dir(self.res_out_var)).grid(row=3, column=2)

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
        ttk.Label(bar, text="Week:").pack(side="left")
        self.week_cb = ttk.Combobox(bar, textvariable=self.week_var, state="readonly", width=26)
        self.week_cb.pack(side="left", padx=(4, 12))
        self.week_cb.bind("<<ComboboxSelected>>", lambda e: self.refresh_log())

        ttk.Label(bar, text="Show:").pack(side="left")
        cb = ttk.Combobox(bar, textvariable=self.show_var, state="readonly", width=15,
                          values=["All activity", "Run summaries", "File details", "Problems only"])
        cb.pack(side="left", padx=(4, 12))
        cb.bind("<<ComboboxSelected>>", lambda e: self.refresh_log())

        ttk.Label(bar, text="Search:").pack(side="left")
        ent = ttk.Entry(bar, textvariable=self.search_var, width=24)
        ent.pack(side="left", padx=(4, 4))
        ent.bind("<KeyRelease>", lambda e: self.refresh_log())
        ttk.Button(bar, text="Clear", width=6,
                   command=lambda: (self.search_var.set(""), self.refresh_log())).pack(side="left")
        self.count_label = ttk.Label(bar, text="", foreground="#777")
        self.count_label.pack(side="right")

        cols = ("user", "computer", "when", "what", "status", "method", "by", "item", "from", "to", "size", "details")
        heads = {"user": "User", "computer": "Computer", "when": "When", "what": "What Happened",
                 "status": "Status", "method": "Method", "by": "Triggered By",
                 "item": "File / Folder", "from": "From", "to": "To",
                 "size": "Size", "details": "Details"}
        widths = {"user": 110, "computer": 110, "when": 150, "what": 155, "status": 80, "method": 65,
                  "by": 90, "item": 200, "from": 190, "to": 190, "size": 75, "details": 480}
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
        ttk.Button(b, text="Refresh", command=self._refresh_all_log_views).pack(side="left")
        ttk.Button(b, text="📄  HTML Report", command=self.export_report).pack(side="left", padx=6)
        ttk.Button(b, text="📊  Weekly Excel", command=self._open_selected_excel).pack(side="left")
        ttk.Button(b, text="📅  Daily Excel", command=self._open_selected_daily_excel).pack(side="left", padx=6)
        ttk.Button(b, text="Raw CSV", command=self._open_selected_csv).pack(side="left")
        ttk.Button(b, text="Week Folder", command=self._open_selected_week_folder).pack(side="left", padx=6)
        ttk.Label(b, text="Tip: double-click any row for full details",
                  foreground="#777").pack(side="right")

    def _build_settings_tab(self, p):
        # Default Protection Password section
        pw_box = ttk.LabelFrame(p, text="Default Protection Password", padding=12)
        pw_box.pack(fill="x")
        pw_box.columnconfigure(1, weight=1)

        self.set_pw_status_lbl = ttk.Label(pw_box, text="", font=("Segoe UI", 9, "bold"))
        self.set_pw_status_lbl.grid(row=0, column=0, columnspan=3, sticky="w", pady=(0, 10))

        ttk.Label(pw_box, text="New default password:").grid(row=1, column=0, sticky="w", pady=4)
        self.set_pw_entry = ttk.Entry(pw_box, textvariable=self.set_pw_var, show="•", width=36)
        self.set_pw_entry.grid(row=1, column=1, sticky="ew", padx=8, pady=4)
        ttk.Checkbutton(
            pw_box, text="Show", variable=self.set_show_pw_var,
            command=self._toggle_set_pw_visibility).grid(row=1, column=2, sticky="w")

        ttk.Label(pw_box, text="Confirm password:").grid(row=2, column=0, sticky="w", pady=4)
        self.set_pw_confirm_entry = ttk.Entry(pw_box, textvariable=self.set_pw_confirm_var, show="•", width=36)
        self.set_pw_confirm_entry.grid(row=2, column=1, sticky="ew", padx=8, pady=4)

        self.set_pw_hint_lbl = ttk.Label(pw_box, text="", foreground="#666")
        self.set_pw_hint_lbl.grid(row=3, column=0, columnspan=3, sticky="w", pady=(4, 8))

        btns = ttk.Frame(pw_box)
        btns.grid(row=4, column=0, columnspan=3, sticky="w")
        self.btn_save_def_pw = ttk.Button(
            btns, text="Save Default Password", style="Big.TButton",
            command=self.save_default_password)
        self.btn_save_def_pw.pack(side="left")
        self.btn_clear_def_pw = ttk.Button(
            btns, text="Clear Default Password", style="Big.TButton",
            command=self.clear_default_password)
        self.btn_clear_def_pw.pack(side="left", padx=8)

        storage_note = (
            "Stored encrypted with Windows DPAPI (readable only by this Windows user on this PC)."
            if dpapi_available() else
            "Non-Windows system: stored in memory for this session only (must be re-entered after restart)."
        )
        ttk.Label(pw_box, text=storage_note, foreground="#555").grid(
            row=5, column=0, columnspan=3, sticky="w", pady=(10, 2))
        ttk.Label(
            pw_box,
            text="Scheduled jobs snapshot the password at the time you click Schedule, so updating or clearing "
                 "the default password later will not break pending schedules.",
            foreground="#555", wraplength=980, justify="left"
        ).grid(row=6, column=0, columnspan=3, sticky="w", pady=(2, 2))
        ttk.Label(
            pw_box,
            text="⚠ No password recovery: if you lose your default password, archives encrypted with it cannot be opened.",
            foreground="#7a4a00"
        ).grid(row=7, column=0, columnspan=3, sticky="w", pady=(4, 0))

        # Audit Logs storage info section
        st_box = ttk.LabelFrame(p, text="Audit Logs Storage (Weekly Folders)", padding=12)
        st_box.pack(fill="x", pady=(14, 0))
        st_box.columnconfigure(1, weight=1)

        ttk.Label(st_box, text="Audit Logs folder:").grid(row=0, column=0, sticky="w", pady=3)
        self.st_root_lbl = ttk.Label(st_box, text="", foreground="#1c2430")
        self.st_root_lbl.grid(row=0, column=1, sticky="w", padx=8, pady=3)

        ttk.Label(st_box, text="Active week folder:").grid(row=1, column=0, sticky="w", pady=3)
        self.st_week_lbl = ttk.Label(st_box, text="", foreground="#0b5cad")
        self.st_week_lbl.grid(row=1, column=1, sticky="w", padx=8, pady=3)

        ttk.Label(st_box, text="Active daily log:").grid(row=2, column=0, sticky="w", pady=3)
        self.st_csv_lbl = ttk.Label(st_box, text="", foreground="#1c2430")
        self.st_csv_lbl.grid(row=2, column=1, sticky="w", padx=8, pady=3)

        ttk.Label(st_box, text="Weekly cycle:").grid(row=3, column=0, sticky="w", pady=3)
        self.st_anchor_lbl = ttk.Label(st_box, text="", foreground="#555")
        self.st_anchor_lbl.grid(row=3, column=1, sticky="w", padx=8, pady=3)

        st_btns = ttk.Frame(st_box)
        st_btns.grid(row=4, column=0, columnspan=2, sticky="w", pady=(10, 0))
        ttk.Button(st_btns, text="Open Audit Logs Folder",
                   command=lambda: self._open_path(AUDIT_LOGS_DIR)).pack(side="left")
        ttk.Button(st_btns, text="Open Active Week Folder",
                   command=lambda: self._open_path(self.log.current_week_dir)).pack(side="left", padx=8)

    # ---------------- UI state & helpers ---------------- #
    def _go_to_settings(self):
        self.nb.select(self.tab_settings)
        self.set_pw_entry.focus_set()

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

    def _toggle_set_pw_visibility(self):
        ch = "" if self.set_show_pw_var.get() else "•"
        self.set_pw_entry.config(show=ch)
        self.set_pw_confirm_entry.config(show=ch)

    def _selected_pw_mode(self) -> str:
        return PW_MODE_CHOICES.get(self.pw_mode_var.get(), PW_MODE_CUSTOM)

    def _selected_enc_files_mode(self) -> str:
        return ENC_FILES_CHOICES.get(self.enc_files_var.get(), ENC_FILES_INCLUDE)

    def _resolve_transfer_password(self):
        """Return (password, is_valid, error_message) for the current Transfer tab configuration."""
        if not self.protect_var.get():
            return "", True, ""
        if not HAS_PY7ZR:
            return "", False, "py7zr is not installed (run: pip install py7zr)."
        if self._selected_pw_mode() == PW_MODE_DEFAULT:
            if self._default_password and len(self._default_password) >= MIN_PASSWORD_LEN:
                return self._default_password, True, ""
            return "", False, "No default password saved — set one in Settings or choose a transfer password."
        pw = self.pw_var.get()
        confirm = self.pw_confirm_var.get()
        if len(pw) < MIN_PASSWORD_LEN:
            return "", False, f"Enter a password of at least {MIN_PASSWORD_LEN} characters."
        if pw != confirm:
            return "", False, "Passwords do not match."
        return pw, True, ""

    def _update_protection_ui(self, *_):
        protected = self.protect_var.get()
        pw_mode = self._selected_pw_mode()

        if protected:
            self.conflict_lbl.grid_remove()
            self.conflict_cb.grid_remove()
            self.pw_mode_cb.config(state="readonly")
            self.level_cb.config(state="readonly")
            self.enc_files_cb.config(state="readonly")

            if pw_mode == PW_MODE_DEFAULT:
                self.custom_pw_frame.grid_remove()
                self.def_pw_bar.grid()
                if self._default_password:
                    self.def_pw_status_lbl.config(
                        text="✔ Using saved default password from Settings.",
                        foreground="#2e6b1e")
                    self.btn_go_settings.config(text="Manage in Settings")
                else:
                    self.def_pw_status_lbl.config(
                        text="⚠ No default password saved in Settings yet.",
                        foreground="#8f3232")
                    self.btn_go_settings.config(text="Set Default Password...")
            else:
                self.def_pw_bar.grid_remove()
                self.custom_pw_frame.grid()
                for w in (self.pw_entry, self.pw_confirm_entry, self.btn_show_pw):
                    w.config(state="normal")
                hint, color, len_ok = password_strength(self.pw_var.get())
                if len_ok and self.pw_confirm_var.get() and self.pw_var.get() != self.pw_confirm_var.get():
                    hint, color = "Passwords do not match.", "#8f3232"
                elif len_ok and not self.pw_confirm_var.get():
                    hint, color = f"{hint} Confirm password to continue.", color
                self.pw_hint_label.config(text=hint, foreground=color)
        else:
            self.conflict_lbl.grid()
            self.conflict_cb.grid()
            self.pw_mode_cb.config(state="disabled")
            self.level_cb.config(state="disabled")
            self.enc_files_cb.config(state="disabled")
            self.def_pw_bar.grid_remove()
            self.custom_pw_frame.grid()
            for w in (self.pw_entry, self.pw_confirm_entry, self.btn_show_pw):
                w.config(state="disabled")
            self.pw_hint_label.config(text="Protection is off (plain copy/move).", foreground="#666")

        _, pw_ok, block_msg = self._resolve_transfer_password()
        can_run = (not self.running) and pw_ok
        self.btn_run.config(state="normal" if can_run else "disabled")
        self.btn_sched.config(state="normal" if pw_ok else "disabled")
        self.block_hint.config(text="" if pw_ok else block_msg)

    def _update_settings_pw_ui(self, *_):
        if self._default_password:
            how = "encrypted with Windows DPAPI" if dpapi_available() else "session memory only"
            self.set_pw_status_lbl.config(
                text=f"✔ Default password is saved ({how}).",
                foreground="#2e6b1e")
            self.btn_clear_def_pw.config(state="normal")
        else:
            self.set_pw_status_lbl.config(
                text="No default password is saved.",
                foreground="#666")
            self.btn_clear_def_pw.config(state="disabled")

        pw = self.set_pw_var.get()
        confirm = self.set_pw_confirm_var.get()
        hint, color, len_ok = password_strength(pw)
        if len_ok and confirm and pw != confirm:
            hint, color = "Passwords do not match.", "#8f3232"
            can_save = False
        elif len_ok and not confirm:
            hint, color = f"{hint} Confirm password to save.", color
            can_save = False
        else:
            can_save = len_ok and (pw == confirm)
        self.set_pw_hint_lbl.config(text=hint, foreground=color)
        self.btn_save_def_pw.config(state="normal" if can_save else "disabled")

    def _update_restore_pw_ui(self, *_):
        has_def = bool(self._default_password)
        if not has_def and self.res_use_def_var.get():
            self.res_use_def_var.set(False)
        self.res_use_def_cb.config(state="normal" if has_def else "disabled")
        if self.res_use_def_var.get() and has_def:
            self.res_pw_entry.config(state="disabled")
            self.res_show_cb.config(state="disabled")
        else:
            self.res_pw_entry.config(state="normal")
            self.res_show_cb.config(state="normal")

    def _update_storage_labels(self):
        self.footer_log_label.config(text=f"Active audit log: {self.log.daily_excel_path}")
        self.st_root_lbl.config(text=AUDIT_LOGS_DIR)
        self.st_week_lbl.config(text=self.log.current_week_dir)
        self.st_csv_lbl.config(
            text=f"{os.path.basename(self.log.daily_excel_path)}  (raw: raw_csv\\{os.path.basename(self.log.path)})")
        self.st_anchor_lbl.config(
            text=f"Anchored to {self._audit_week_anchor.strftime('%b %d, %Y')} · "
                 f"7-day inclusive folders (auto-rollover)")

    def _open_path(self, path):
        if not os.path.exists(path):
            messagebox.showinfo(APP_NAME, f"File or folder does not exist yet:\n{path}")
            return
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
        self.hour_var.set(f"{(t.hour % 12) or 12:02d}")
        self.min_var.set(f"{t.minute:02d}")
        self.ampm_var.set("PM" if t.hour >= 12 else "AM")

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
            "password_mode": self._selected_pw_mode(),
            "encrypted_files": self._selected_enc_files_mode(),
        }

    def _set_busy(self, busy: bool):
        self.running = busy
        self.btn_stop.config(state="normal" if busy else "disabled")
        self._update_protection_ui()

    def _refresh_excel_quietly(self, include_all_days: bool = False, week_label: str = ""):
        """Keep daily and weekly .xlsx workbooks synced without blocking UI or creating empty files."""
        try:
            target_week = week_label or self.log.current_week_label
            if include_all_days:
                self.log.export_excel(target_week, include_daily=True)
            else:
                self.log.export_daily_excel()
                self.log.export_excel(target_week, include_daily=False)
        except Exception:
            pass

    def _trigger_excel_sync_async(self, week_label: str = ""):
        threading.Thread(
            target=lambda: self._refresh_excel_quietly(include_all_days=False, week_label=week_label),
            daemon=True,
        ).start()

    # ---------------- settings actions ---------------- #
    def save_default_password(self):
        pw = self.set_pw_var.get()
        confirm = self.set_pw_confirm_var.get()
        if len(pw) < MIN_PASSWORD_LEN:
            messagebox.showerror(APP_NAME, f"Default password must be at least {MIN_PASSWORD_LEN} characters.")
            return
        if pw != confirm:
            messagebox.showerror(APP_NAME, "Passwords do not match.")
            return

        self._default_password = pw
        self.set_pw_var.set("")
        self.set_pw_confirm_var.set("")
        self.set_show_pw_var.set(False)
        self._toggle_set_pw_visibility()

        self._save_settings()
        self.log.write(
            EV_DEF_PW_SAVED, status=BLANK,
            details="Default Protection password was saved in Settings "
                    f"({'encrypted with Windows DPAPI' if dpapi_available() else 'session memory only'})."
        )
        self._trigger_excel_sync_async()
        self._update_settings_pw_ui()
        self._update_protection_ui()
        self._update_restore_pw_ui()
        self.refresh_log()
        messagebox.showinfo(APP_NAME, "Default Protection password saved.")

    def clear_default_password(self):
        if not self._default_password:
            return
        if not messagebox.askyesno(
            APP_NAME,
            "Clear the saved default password?\n\n"
            "Any already-scheduled transfer keeps its own encrypted snapshot and will still run."
        ):
            return
        self._default_password = ""
        self._save_settings()
        self.log.write(EV_DEF_PW_CLEARED, status=BLANK,
                       details="Default Protection password was cleared from Settings.")
        self._trigger_excel_sync_async()
        self._update_settings_pw_ui()
        self._update_protection_ui()
        self._update_restore_pw_ui()
        self.refresh_log()

    # ---------------- settings persistence ---------------- #
    def _save_settings(self):
        sched_blob = None
        if self.next_run and self.job and self.job.get("protect") and self._sched_password:
            sched_blob = dpapi_encrypt(self._sched_password)  # Windows only; None elsewhere
        def_blob = dpapi_encrypt(self._default_password) if self._default_password else None

        data = {
            "source": self.src_var.get(),
            "destination": self.dst_var.get(),
            "mode": self.mode_var.get(),
            "conflict": self.conflict_var.get(),
            "repeat": self.repeat_var.get(),
            "protect": bool(self.protect_var.get()),
            "password_mode": self._selected_pw_mode(),
            "level": self.level_var.get(),
            "encrypted_files": self._selected_enc_files_mode(),
            "default_password_dpapi": def_blob,
            "password_dpapi": sched_blob,
            "audit_week_anchor": self._audit_week_anchor.strftime("%Y-%m-%d"),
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

        saved_enc_mode = d.get("encrypted_files")
        if saved_enc_mode in ENC_FILES_LABELS:
            self.enc_files_var.set(ENC_FILES_LABELS[saved_enc_mode])

        # Recover saved default password (Windows DPAPI)
        def_pw = dpapi_decrypt(d.get("default_password_dpapi") or "")
        if def_pw:
            self._default_password = def_pw

        saved_pw_mode = d.get("password_mode")
        if saved_pw_mode in PW_MODE_LABELS:
            self.pw_mode_var.set(PW_MODE_LABELS[saved_pw_mode])
        else:
            default_choice = PW_MODE_DEFAULT if self._default_password else PW_MODE_CUSTOM
            self.pw_mode_var.set(PW_MODE_LABELS[default_choice])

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

    # ---------------- transfer & schedule actions ---------------- #
    def _confirm_nested_archives(self, job: dict, for_schedule: bool = False) -> bool:
        if job.get("encrypted_files", ENC_FILES_INCLUDE) == ENC_FILES_EXCLUDE:
            return True
        nested = _find_encrypted_archives(job["source"])
        if not nested:
            return True
        preview = "\n".join(f"  • {name}" for name in nested[:5])
        if len(nested) > 5:
            preview += f"\n  …and {len(nested) - 5} more"
        prompt_end = "Schedule it anyway?" if for_schedule else "Continue?"
        return messagebox.askyesno(
            APP_NAME,
            f"The source folder contains {len(nested)} existing encrypted archive"
            f"{'' if len(nested) == 1 else 's'} (.7z/.zip/.rar):\n\n{preview}\n\n"
            "They will be bundled inside the new encrypted archive and will "
            "keep their original password(s).\n\n"
            "Tip: To skip them and leave them in the source folder, click No "
            f"and set 'Encrypted archives' to Exclude.\n\n{prompt_end}"
        )

    def run_now(self):
        if self.running:
            return
        pw, pw_ok, pw_err = self._resolve_transfer_password()
        if not pw_ok:
            messagebox.showerror(APP_NAME, pw_err)
            return
        job = self._current_job()
        err = validate_paths(job["source"], job["destination"])
        if err:
            messagebox.showerror(APP_NAME, err)
            return
        if job["protect"] and not self._confirm_nested_archives(job, for_schedule=False):
            return
        if job["mode"] == "move":
            note = ("Move will REMOVE originals from the source folder AFTER the encrypted archive "
                    "is created and verified.\n\nContinue?"
                    if job["protect"] else
                    "Move will REMOVE the files from the source folder.\n\nContinue?")
            if not messagebox.askyesno(APP_NAME, note):
                return
        self._save_settings()
        self._start(job, BY_RUN_NOW, pw)

    def stop_run(self):
        if self.running:
            self.cancel.set()
            self.status_label.config(text="Stopping after the current file...")

    def schedule(self):
        pw, pw_ok, pw_err = self._resolve_transfer_password()
        if not pw_ok:
            messagebox.showerror(APP_NAME, pw_err)
            return
        job = self._current_job()
        err = validate_paths(job["source"], job["destination"])
        if err:
            messagebox.showerror(APP_NAME, err)
            return
        try:
            h12 = int(self.hour_var.get().strip())
            minute = int(self.min_var.get().strip())
            ampm = self.ampm_var.get().strip().upper()
            if not (1 <= h12 <= 12) or not (0 <= minute <= 59) or ampm not in ("AM", "PM"):
                raise ValueError("Time out of range")
            h24 = (0 if h12 == 12 else h12) if ampm == "AM" else (12 if h12 == 12 else h12 + 12)
            when = datetime.strptime(
                f"{self.date_var.get().strip()} {h24:02d}:{minute:02d}",
                DT_FORMAT)
        except ValueError:
            messagebox.showerror(
                APP_NAME,
                "Please enter a valid date (YYYY-MM-DD) and 12-hour time (01:00–12:59 AM/PM).")
            return
        if when <= datetime.now():
            messagebox.showerror(APP_NAME, "The scheduled time must be in the future.")
            return
        if job["protect"] and not self._confirm_nested_archives(job, for_schedule=True):
            return
        if job["mode"] == "move" and not messagebox.askyesno(
                APP_NAME, "This job will MOVE (remove) files from the source folder when it runs.\n\nSchedule it?"):
            return

        # Snapshot the password at Schedule time (encrypted with DPAPI in settings.json)
        self.job, self.next_run = job, when
        self._sched_password = pw if job["protect"] else ""
        if job["protect"]:
            src_note = ("default password snapshot"
                        if job.get("password_mode") == PW_MODE_DEFAULT
                        else "custom transfer password")
            enc_note = (", excluding encrypted archives"
                        if job.get("encrypted_files") == ENC_FILES_EXCLUDE else "")
            prot_note = f" Protected: 7z, AES-256 ({job['level']}, {src_note}{enc_note})."
        else:
            prot_note = " Unprotected."
        self.log.write(EV_SCHED_SET, OK, trigger=BY_SCHEDULE, method=method_label(job["mode"]),
                       source=job["source"], destination=job["destination"],
                       details=f"Will run on {when.strftime(NICE_DT)}. Repeat: {job['repeat']}.{prot_note}")
        self._trigger_excel_sync_async()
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
        self._trigger_excel_sync_async()
        self.job, self.next_run, self._sched_password = None, None, ""
        self._save_settings()
        self._update_sched_label()
        self.refresh_log()

    def _update_sched_label(self):
        if self.next_run and self.job:
            if self.job.get("protect"):
                tag = f"Protected ({self.job.get('level', 'Normal')})"
                if self.job.get("encrypted_files") == ENC_FILES_EXCLUDE:
                    tag += ", exclude encrypted"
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
        start_week = self.log.current_week_label
        try:
            result = run_transfer(job, trigger, self.log,
                                  lambda d, t, n: self.q.put(("progress", d, t, n)),
                                  self.cancel, password=password)
        except Exception as e:
            self.log.write(EV_FINISH, FAILED, trigger=trigger, method=method_label(job.get("mode")),
                           source=job.get("source", ""), destination=job.get("destination", ""),
                           details=f"The transfer stopped because of an error. {explain_error(e)}")
            result = {"status": FAILED, "summary": explain_error(e)}
        # Always notify the UI first so a locked Excel file can never stall the window
        self.q.put(("done", trigger, result))
        self._refresh_excel_quietly(include_all_days=(self.log.current_week_label != start_week))

    # ---------------- restore ---------------- #
    def start_restore(self):
        if self.restoring:
            return
        arc = self.res_arc_var.get().strip()
        pw = self._default_password if self.res_use_def_var.get() else self.res_pw_var.get()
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
        try:
            result = run_restore(arc, pw, out_dir, self.log,
                                 lambda d, t, n: self.q.put(("res_progress", d, t, n)))
        except Exception as e:
            result = {"status": FAILED, "summary": f"Could not restore the archive. {explain_error(e)}"}
        # Always notify the UI first so Restore never gets stuck
        self.q.put(("res_done", result))
        self._refresh_excel_quietly()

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
        """Once a second: flush queued logs, handle daily/weekly rollover, and fire due schedules."""
        prev_week = self.log.current_week_label
        rolled = self.log.flush()
        if rolled:
            self._update_storage_labels()
            was_on_active = (self.week_var.get() == prev_week)
            self._refresh_week_choices(select_current=was_on_active)
            self.refresh_log()

        if self.log.last_error:
            self.warn_label.config(
                text=f"⚠ The audit log can't be saved right now (is '{os.path.basename(self.log.path)}' open in Excel?). "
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
    def _refresh_week_choices(self, select_current: bool = False):
        weeks = self.log.list_weeks()
        choices = weeks + [ALL_WEEKS_LABEL]
        self.week_cb.config(values=choices)
        if select_current or self.week_var.get() not in choices:
            self.week_var.set(self.log.current_week_label)

    def _refresh_all_log_views(self):
        self._refresh_week_choices(select_current=False)
        self.refresh_log()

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
        selected_week = self.week_var.get() or self.log.current_week_label
        rows = self.log.read_week(selected_week)
        self._update_summary(rows, selected_week)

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
                r.get("User", BLANK) or BLANK,
                r.get("Computer", BLANK) or BLANK,
                f"{r.get('Date', '')}  {r.get('Time', '')}",
                r.get("What Happened", ""),
                status,
                r.get("Method", ""),
                r.get("Triggered By", ""),
                r.get("File / Folder", ""),
                r.get("From", ""),
                r.get("To", ""),
                r.get("Size", ""),
                r.get("Details", ""),
            ))
        extra = "  (newest 2,000 shown)" if len(matched) > 2000 else ""
        self.count_label.config(text=f"Showing {len(shown)} of {len(rows)} entries{extra}")

    def _update_summary(self, rows, week_label):
        last = next((r for r in reversed(rows) if r.get("What Happened") == EV_FINISH), None)
        if not last:
            self.summary_label.config(
                text=f"No transfers recorded for {week_label}.",
                background="#eef3f9", foreground="#1c2430")
            return
        status = last.get("Status", "")
        st = STATUS_STYLE.get(status, DEFAULT_STYLE)
        icon = {OK: "✔", FAILED: "✖", STOPPED: "■", SKIPPED: "⚠"}.get(status, "ℹ")
        self.summary_label.config(
            text=f"{icon}  Last transfer ({week_label}): {last.get('Date')} {last.get('Time')}  ·  "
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

    def _open_selected_excel(self):
        week = self.week_var.get() or self.log.current_week_label
        try:
            ok, res = self.log.export_excel(week)
        except Exception as e:
            messagebox.showerror(APP_NAME, f"Could not create the Excel workbook.\n\n{explain_error(e)}")
            return
        if not ok:
            messagebox.showinfo(APP_NAME, res)
            return
        self._open_path(res)

    def _open_selected_daily_excel(self):
        week = self.week_var.get() or self.log.current_week_label
        csv_path = self.log.get_week_csv_path(week)
        try:
            ok, res = self.log.export_daily_excel(csv_path)
        except Exception as e:
            messagebox.showerror(APP_NAME, f"Could not create the daily Excel workbook.\n\n{explain_error(e)}")
            return
        if not ok:
            messagebox.showinfo(APP_NAME, res)
            return
        self._open_path(res)

    def _open_selected_csv(self):
        week = self.week_var.get() or self.log.current_week_label
        if week == ALL_WEEKS_LABEL:
            self._open_path(self.log.path)
        else:
            self._open_path(self.log.get_week_csv_path(week))

    def _open_selected_week_folder(self):
        week = self.week_var.get() or self.log.current_week_label
        self._open_path(self.log.get_week_dir(week))

    def export_report(self):
        week = self.week_var.get() or self.log.current_week_label
        rows = self.log.read_week(week)
        report_path = self.log.get_week_report_path(week)
        source_label = AUDIT_LOGS_DIR if week == ALL_WEEKS_LABEL else self.log.get_week_csv_path(week)
        try:
            os.makedirs(os.path.dirname(report_path), exist_ok=True)
            with open(report_path, "w", encoding="utf-8") as f:
                f.write(build_report_html(rows, source_label, self.log.user, self.log.computer, week_label=week))
            webbrowser.open(Path(report_path).as_uri())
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
        self.log.flush()
        self.destroy()


if __name__ == "__main__":
    App().mainloop()