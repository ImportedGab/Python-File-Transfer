"""
Scheduled File Transfer — Shadcn UI Wrapper (pywebview, v1.4.5 compatible)
==========================================================================
Thin pywebview wrapper around file_transfer_scheduler.py on feat/nested-archive-notice.
Leaves file_transfer_scheduler.py untouched and shares settings.json, DPAPI,
Restore, scheduling, and weekly/daily Audit Logs.

Run directly:
    pip install pywebview
    python ui_modern.py

Build standalone .exe (Windows):
    pyinstaller --clean --onefile --windowed --collect-all py7zr --collect-all openpyxl ^
        --add-data "ui;ui" --hidden-import=clr ^
        --exclude-module PyQt5 --exclude-module PySide6 ^
        --name FileTransferScheduler_Modern ui_modern.py
"""

import ctypes
import json
import os
import subprocess
import sys
import threading
import webbrowser
from datetime import datetime, timedelta
from pathlib import Path

try:
    import webview
except ImportError:
    print("Missing dependency: run 'pip install pywebview' first.")
    sys.exit(1)

import file_transfer_scheduler as core

FOLDER_DLG = webview.FileDialog.FOLDER if hasattr(webview, "FileDialog") else webview.FOLDER_DIALOG
OPEN_DLG = webview.FileDialog.OPEN if hasattr(webview, "FileDialog") else webview.OPEN_DIALOG

# Safe compatibility constants (works across v1.4.5 Include/Exclude & Path B builds)
ENC_FILES_INCLUDE = getattr(core, "ENC_FILES_INCLUDE", "include")
ENC_FILES_EXCLUDE = getattr(core, "ENC_FILES_EXCLUDE", "exclude")
ENC_FILES_CHOICES = getattr(
    core,
    "ENC_FILES_CHOICES",
    {
        "Include (bundle inside new archive)": ENC_FILES_INCLUDE,
        "Exclude (skip & leave in source)": ENC_FILES_EXCLUDE,
    },
)
ENC_FILES_LABELS = getattr(
    core,
    "ENC_FILES_LABELS",
    {v: k for k, v in ENC_FILES_CHOICES.items()},
)
SEVENZ_SIG = getattr(core, "SEVENZ_SIGNATURE", b"7z\xbc\xaf\x27\x1c")
HAS_OPENPYXL = bool(getattr(core, "HAS_OPENPYXL", False))


def resource_path(rel_path: str) -> str:
    """Locate bundled assets (ui/index.html) in dev and PyInstaller --onefile."""
    base = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))
    return os.path.join(base, rel_path)


def _confirm_dialog(title: str, message: str) -> bool:
    """Native Windows Yes/No confirmation for the window close event."""
    if sys.platform.startswith("win"):
        MB_YESNO = 0x04
        MB_ICONWARNING = 0x30
        MB_DEFBUTTON2 = 0x100
        IDYES = 6
        return (
            ctypes.windll.user32.MessageBoxW(
                None, message, title, MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2
            )
            == IDYES
        )
    return True


def _find_nested_archives(source: str):
    """Use backend detector for encrypted .7z/.zip/.rar (or .7z fallback)."""
    if not source or not os.path.isdir(source):
        return []
    fn_all = getattr(core, "_find_encrypted_archives", None)
    if callable(fn_all):
        return list(fn_all(source))
    fn_7z = getattr(core, "_find_sevenz_files", None)
    if callable(fn_7z):
        return list(fn_7z(source))
    found = []
    for root, _dirs, files in os.walk(source):
        rel_root = os.path.relpath(root, source)
        for name in files:
            if not name.lower().endswith(".7z"):
                continue
            full = os.path.join(root, name)
            try:
                with open(full, "rb") as f:
                    if f.read(len(SEVENZ_SIG)) == SEVENZ_SIG:
                        found.append(name if rel_root == "." else os.path.join(rel_root, name))
            except OSError:
                pass
    return found


def _open_local_path(path: str):
    if sys.platform.startswith("win"):
        os.startfile(path)  # type: ignore[attr-defined]
    elif sys.platform == "darwin":
        subprocess.Popen(["open", path])
    else:
        subprocess.Popen(["xdg-open", path])


def _parse_12h_datetime(date_str: str, hour_val, minute_val, ampm_val: str):
    """Parse YYYY-MM-DD + 12-hour (01..12, 00..59, AM/PM) into a datetime."""
    h12 = int(str(hour_val).strip())
    minute = int(str(minute_val).strip())
    ampm = str(ampm_val or "").strip().upper()
    if ampm in ("AM", "PM"):
        if not (1 <= h12 <= 12) or not (0 <= minute <= 59):
            raise ValueError("Time out of range")
        h24 = (0 if h12 == 12 else h12) if ampm == "AM" else (12 if h12 == 12 else h12 + 12)
    else:
        if not (0 <= h12 <= 23) or not (0 <= minute <= 59):
            raise ValueError("Time out of range")
        h24 = h12
    return datetime.strptime(f"{date_str.strip()} {h24:02d}:{minute:02d}", core.DT_FORMAT)


class BridgeApi:
    """Exposed to JS as window.pywebview.api. Keep all internals prefixed with '_'."""

    def __init__(self):
        self._window = None
        self._ready = False
        self._closed = False
        self._stop_ticker = threading.Event()
        self._lock = threading.Lock()

        self._anchor_date = core.load_anchor_date_from_settings()
        self._log = core.AuditLog(core.AUDIT_LOGS_DIR, self._anchor_date)
        self._cancel = threading.Event()
        self._running = False
        self._restoring = False

        self._job = None
        self._next_run = None
        self._default_password = ""
        self._sched_password = ""
        self._missed = None

        self._ui_state = {
            "source": "",
            "destination": "",
            "mode": "copy",
            "conflict": "Skip existing files",
            "repeat": "Once",
            "protect": True,
            "encrypted_files": ENC_FILES_INCLUDE,
            "password_mode": core.PW_MODE_CUSTOM,
            "level": "Normal",
        }
        self._status_text = "Ready."
        self._load_settings()

        # Only log missed schedules on launch (no idle Program opened rows)
        if self._missed:
            m_job, m_when = self._missed
            self._log.write(
                core.EV_SCHED_MISSED,
                core.FAILED,
                trigger=core.BY_SCHEDULE,
                method=core.method_label(m_job.get("mode")),
                source=m_job.get("source", ""),
                destination=m_job.get("destination", ""),
                details=(
                    f"The program was closed at the scheduled time "
                    f"({m_when.strftime(core.NICE_DT)}), so this transfer did not run."
                ),
            )
            self._trigger_excel_sync_async()

    def _attach_window(self, window):
        self._window = window
        window.events.loaded += self._on_loaded
        window.events.closing += self._on_closing
        window.events.closed += self._on_closed

    def _on_loaded(self):
        self._ready = True
        self._stop_ticker.clear()
        threading.Thread(target=self._tick_loop, daemon=True).start()

    def _on_closing(self):
        if self._closed:
            return True
        if self._running and not _confirm_dialog(
            core.APP_NAME, "A transfer is still running. Exit anyway?"
        ):
            return False
        if self._restoring and not _confirm_dialog(
            core.APP_NAME, "A restore is still running. Exit anyway?"
        ):
            return False
        if self._next_run and not _confirm_dialog(
            core.APP_NAME,
            "A transfer is scheduled, but it only runs while this program is open.\n\nExit anyway?",
        ):
            return False
        self._closed = True
        self._stop_ticker.set()
        self._save_settings()
        return True

    def _on_closed(self):
        self._closed = True
        self._ready = False
        self._stop_ticker.set()

    def _push(self, kind: str, data=None):
        if not self._ready or not self._window or self._closed:
            return
        payload = json.dumps({"type": kind, "data": data}, ensure_ascii=True)
        try:
            self._window.evaluate_js(f"if (window.__onEvent) window.__onEvent({payload});")
        except Exception:
            pass

    # ---------------- Excel background sync ---------------- #
    def _refresh_excel_quietly(self, include_all_days: bool = False):
        try:
            week = self._log.current_week_label
            if include_all_days:
                try:
                    self._log.export_excel(week, include_daily=True)
                except TypeError:
                    self._log.export_excel(week)
            else:
                if hasattr(self._log, "export_daily_excel"):
                    self._log.export_daily_excel()
                try:
                    self._log.export_excel(week, include_daily=False)
                except TypeError:
                    self._log.export_excel(week)
        except Exception:
            pass

    def _trigger_excel_sync_async(self, include_all_days: bool = False):
        threading.Thread(
            target=self._refresh_excel_quietly,
            args=(include_all_days,),
            daemon=True,
        ).start()

    # ---------------- persistence ---------------- #
    def _save_settings(self):
        try:
            with open(core.SETTINGS_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
            if not isinstance(data, dict):
                data = {}
        except (OSError, ValueError):
            data = {}

        sched_blob = None
        if self._next_run and self._job and self._job.get("protect") and self._sched_password:
            sched_blob = core.dpapi_encrypt(self._sched_password)
        def_blob = core.dpapi_encrypt(self._default_password) if self._default_password else None

        data.update(
            {
                "source": self._ui_state.get("source", ""),
                "destination": self._ui_state.get("destination", ""),
                "mode": self._ui_state.get("mode", "copy"),
                "conflict": self._ui_state.get("conflict", "Skip existing files"),
                "repeat": self._ui_state.get("repeat", "Once"),
                "protect": bool(self._ui_state.get("protect", True)),
                "encrypted_files": self._ui_state.get("encrypted_files", ENC_FILES_INCLUDE),
                "password_mode": self._ui_state.get("password_mode", core.PW_MODE_CUSTOM),
                "level": self._ui_state.get("level", "Normal"),
                "default_password_dpapi": def_blob,
                "password_dpapi": sched_blob,
                "audit_week_anchor": self._anchor_date.strftime("%Y-%m-%d"),
                "job": self._job,
                "next_run": self._next_run.strftime("%Y-%m-%d %H:%M:%S") if self._next_run else None,
            }
        )
        try:
            with open(core.SETTINGS_FILE, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2)
        except OSError:
            pass

    def _load_settings(self):
        try:
            with open(core.SETTINGS_FILE, "r", encoding="utf-8") as f:
                d = json.load(f)
        except (OSError, ValueError):
            return

        self._ui_state["source"] = d.get("source", "")
        self._ui_state["destination"] = d.get("destination", "")
        self._ui_state["mode"] = d.get("mode", "copy")
        if d.get("conflict") in core.CONFLICT_CHOICES:
            self._ui_state["conflict"] = d["conflict"]
        if d.get("repeat") in core.REPEAT_DELTAS:
            self._ui_state["repeat"] = d["repeat"]
        if "protect" in d:
            self._ui_state["protect"] = bool(d["protect"])
        if d.get("level") in core.COMPRESSION_LEVELS:
            self._ui_state["level"] = d["level"]
        if d.get("encrypted_files") in ENC_FILES_LABELS:
            self._ui_state["encrypted_files"] = d["encrypted_files"]

        def_pw = core.dpapi_decrypt(d.get("default_password_dpapi") or "")
        if def_pw:
            self._default_password = def_pw

        saved_pw_mode = d.get("password_mode")
        if saved_pw_mode in core.PW_MODE_LABELS:
            self._ui_state["password_mode"] = saved_pw_mode
        else:
            self._ui_state["password_mode"] = (
                core.PW_MODE_DEFAULT if self._default_password else core.PW_MODE_CUSTOM
            )

        job, nr = d.get("job"), d.get("next_run")
        if job and nr:
            try:
                nr_dt = datetime.strptime(nr, "%Y-%m-%d %H:%M:%S")
            except ValueError:
                nr_dt = None
            if nr_dt and nr_dt > datetime.now():
                self._job, self._next_run = job, nr_dt
                if job.get("protect"):
                    recovered = core.dpapi_decrypt(d.get("password_dpapi") or "")
                    if recovered:
                        self._sched_password = recovered
                    else:
                        self._status_text = (
                            "Scheduled protected job needs its password re-entered after restart "
                            "(please click Schedule again)."
                        )
            elif nr_dt:
                self._missed = (job, nr_dt)
                self._status_text = (
                    f"A scheduled transfer for {nr_dt.strftime(core.NICE_DT)} was missed "
                    "(the program was closed)."
                )

    def _schedule_info(self) -> dict:
        if not self._next_run or not self._job:
            return {"active": False, "text": "No transfer scheduled.", "tone": "muted"}
        if self._job.get("protect"):
            enc_mode = self._job.get("encrypted_files", ENC_FILES_INCLUDE)
            enc_tag = ", Exclude encrypted" if enc_mode == ENC_FILES_EXCLUDE else ", Include encrypted"
            tag = f"Protected ({self._job.get('level', 'Normal')}{enc_tag})"
            needs_pw = not bool(self._sched_password)
            if needs_pw:
                tag += " — PASSWORD REQUIRED (re-schedule)"
            tone = "danger" if needs_pw else "info"
        else:
            tag = "Plain"
            tone = "info"
        txt = (
            f"Next run: {self._next_run.strftime('%Y-%m-%d %I:%M %p')}  ·  "
            f"{core.method_label(self._job['mode'])} ({tag})  ·  "
            f"{self._job['repeat']}  ·  "
            f"{self._job['source']}  →  {self._job['destination']}"
        )
        return {"active": True, "text": txt, "tone": tone}

    def _storage_info(self) -> dict:
        daily_xlsx = getattr(self._log, "daily_excel_path", "")
        csv_name = os.path.basename(self._log.path)
        active_file_text = (
            f"{os.path.basename(daily_xlsx)}  (raw: raw_csv\\{csv_name})"
            if daily_xlsx
            else csv_name
        )
        return {
            "audit_logs_dir": core.AUDIT_LOGS_DIR,
            "current_week_dir": self._log.current_week_dir,
            "current_week_label": self._log.current_week_label,
            "active_file_text": active_file_text,
            "anchor_text": (
                f"Anchored to {self._anchor_date.strftime('%b %d, %Y')} · "
                "7-day inclusive folders (auto-rollover)"
            ),
        }

    # ---------------- JS-callable API ---------------- #
    def get_initial_state(self) -> dict:
        default_dt = datetime.now() + timedelta(minutes=5)
        h24 = default_dt.hour
        ampm = "AM" if h24 < 12 else "PM"
        h12 = h24 % 12 or 12
        weeks = self._log.list_weeks() + [core.ALL_WEEKS_LABEL]
        return {
            "app_name": core.APP_NAME,
            "version": core.APP_VERSION,
            "has_py7zr": core.HAS_PY7ZR,
            "has_openpyxl": HAS_OPENPYXL,
            "has_enc_toggle": hasattr(core, "ENC_FILES_CHOICES"),
            "dpapi_available": core.dpapi_available(),
            "min_password_len": core.MIN_PASSWORD_LEN,
            "has_default_password": bool(self._default_password),
            "running": self._running,
            "restoring": self._restoring,
            "status_text": self._status_text,
            "default_date": default_dt.strftime("%Y-%m-%d"),
            "default_hour": f"{h12:02d}",
            "default_min": default_dt.strftime("%M"),
            "default_ampm": ampm,
            "form": dict(self._ui_state),
            "choices": {
                "conflicts": list(core.CONFLICT_CHOICES.keys()),
                "levels": list(core.COMPRESSION_LEVELS.keys()),
                "repeats": list(core.REPEAT_DELTAS.keys()),
                "enc_files": [
                    {"value": v, "label": k} for k, v in ENC_FILES_CHOICES.items()
                ],
                "pw_modes": [
                    {"value": core.PW_MODE_DEFAULT, "label": core.PW_MODE_LABELS[core.PW_MODE_DEFAULT]},
                    {"value": core.PW_MODE_CUSTOM, "label": core.PW_MODE_LABELS[core.PW_MODE_CUSTOM]},
                ],
                "log_fields": core.LOG_FIELDS,
            },
            "schedule": self._schedule_info(),
            "storage": self._storage_info(),
            "weeks": weeks,
            "all_weeks_label": core.ALL_WEEKS_LABEL,
        }

    def pick_folder(self, current: str = "") -> str:
        init = current if current and os.path.isdir(current) else os.path.expanduser("~")
        try:
            res = self._window.create_file_dialog(FOLDER_DLG, directory=init)
            if res and len(res) > 0:
                return os.path.normpath(res[0])
        except Exception:
            pass
        return ""

    def pick_archive(self, current: str = "") -> str:
        if current and os.path.exists(os.path.dirname(current)):
            init = os.path.dirname(current)
        elif self._ui_state.get("destination") and os.path.isdir(self._ui_state["destination"]):
            init = self._ui_state["destination"]
        else:
            init = os.path.expanduser("~")
        try:
            res = self._window.create_file_dialog(
                OPEN_DLG,
                directory=init,
                allow_multiple=False,
                file_types=("7-Zip archives (*.7z)", "All files (*.*)"),
            )
            if res and len(res) > 0:
                return os.path.normpath(res[0])
        except Exception:
            pass
        return ""

    def _update_ui_state(self, payload: dict):
        for k in (
            "source",
            "destination",
            "mode",
            "conflict",
            "repeat",
            "protect",
            "encrypted_files",
            "password_mode",
            "level",
        ):
            if k in payload:
                self._ui_state[k] = payload[k]

    def _build_job(self, payload: dict) -> dict:
        self._update_ui_state(payload)
        s = (self._ui_state["source"] or "").strip()
        d = (self._ui_state["destination"] or "").strip()
        conflict_label = self._ui_state.get("conflict", "Skip existing files")
        enc_mode = self._ui_state.get("encrypted_files", ENC_FILES_INCLUDE)
        if enc_mode not in ENC_FILES_LABELS:
            enc_mode = ENC_FILES_INCLUDE
        return {
            "source": os.path.normpath(s) if s else "",
            "destination": os.path.normpath(d) if d else "",
            "mode": self._ui_state.get("mode", "copy"),
            "conflict": core.CONFLICT_CHOICES.get(conflict_label, "skip"),
            "repeat": self._ui_state.get("repeat", "Once"),
            "protect": bool(self._ui_state.get("protect", True)),
            "encrypted_files": enc_mode,
            "level": self._ui_state.get("level", "Normal"),
            "password_mode": self._ui_state.get("password_mode", core.PW_MODE_CUSTOM),
        }

    def _resolve_password(self, payload: dict):
        if not payload.get("protect", True):
            return "", True, ""
        if not core.HAS_PY7ZR:
            return "", False, "py7zr is not installed (run: pip install py7zr)."
        if payload.get("password_mode") == core.PW_MODE_DEFAULT:
            if self._default_password and len(self._default_password) >= core.MIN_PASSWORD_LEN:
                return self._default_password, True, ""
            return (
                "",
                False,
                "No default password saved — set one in Settings or choose a custom password.",
            )
        pw = payload.get("password", "")
        confirm = payload.get("confirm", "")
        if len(pw) < core.MIN_PASSWORD_LEN:
            return "", False, f"Enter a password of at least {core.MIN_PASSWORD_LEN} characters."
        if pw != confirm:
            return "", False, "Passwords do not match."
        return pw, True, ""

    def validate_before_confirm(self, payload: dict, for_schedule: bool = False) -> dict:
        """Validate inputs and report nested encrypted archives before modal confirmation."""
        if not for_schedule and self._running:
            return {"ok": False, "error": "A transfer is already running."}
        _pw, pw_ok, pw_err = self._resolve_password(payload)
        if not pw_ok:
            return {"ok": False, "error": pw_err}
        job = self._build_job(payload)
        err = core.validate_paths(job["source"], job["destination"])
        if err:
            return {"ok": False, "error": err}
        if for_schedule:
            try:
                when = _parse_12h_datetime(
                    str(payload.get("date", "")),
                    payload.get("hour", 12),
                    payload.get("minute", 0),
                    str(payload.get("ampm", "AM")),
                )
            except ValueError:
                return {
                    "ok": False,
                    "error": "Please enter a valid date (YYYY-MM-DD) and 12-hour time (01:00–12:59 AM/PM).",
                }
            if when <= datetime.now():
                return {"ok": False, "error": "The scheduled time must be in the future."}

        nested = []
        if job["protect"] and job.get("encrypted_files", ENC_FILES_INCLUDE) != ENC_FILES_EXCLUDE:
            nested = _find_nested_archives(job["source"])
        return {
            "ok": True,
            "nested": nested[:5],
            "nested_count": len(nested),
            "mode": job["mode"],
            "protect": job["protect"],
        }

    def run_now(self, payload: dict) -> dict:
        if self._running:
            return {"ok": False, "error": "A transfer is already running."}
        pw, pw_ok, pw_err = self._resolve_password(payload)
        if not pw_ok:
            return {"ok": False, "error": pw_err}
        job = self._build_job(payload)
        err = core.validate_paths(job["source"], job["destination"])
        if err:
            return {"ok": False, "error": err}
        self._save_settings()
        self._start_transfer(job, core.BY_RUN_NOW, pw)
        return {"ok": True}

    def stop_run(self) -> dict:
        if self._running:
            self._cancel.set()
            self._push("status", "Stopping after the current file...")
        return {"ok": True}

    def schedule_transfer(self, payload: dict) -> dict:
        pw, pw_ok, pw_err = self._resolve_password(payload)
        if not pw_ok:
            return {"ok": False, "error": pw_err}
        job = self._build_job(payload)
        err = core.validate_paths(job["source"], job["destination"])
        if err:
            return {"ok": False, "error": err}
        try:
            when = _parse_12h_datetime(
                str(payload.get("date", "")),
                payload.get("hour", 12),
                payload.get("minute", 0),
                str(payload.get("ampm", "AM")),
            )
        except ValueError:
            return {
                "ok": False,
                "error": "Please enter a valid date (YYYY-MM-DD) and 12-hour time (01:00–12:59 AM/PM).",
            }
        if when <= datetime.now():
            return {"ok": False, "error": "The scheduled time must be in the future."}

        with self._lock:
            self._job = job
            self._next_run = when
            self._sched_password = pw if job["protect"] else ""

        if job["protect"]:
            src_note = (
                "default password snapshot"
                if job.get("password_mode") == core.PW_MODE_DEFAULT
                else "custom transfer password"
            )
            enc_note = (
                ", excluding encrypted archives"
                if job.get("encrypted_files") == ENC_FILES_EXCLUDE
                else ", including encrypted archives"
            )
            prot_note = f" Protected: 7z, AES-256 ({job['level']}, {src_note}{enc_note})."
        else:
            prot_note = " Unprotected."

        self._log.write(
            core.EV_SCHED_SET,
            core.OK,
            trigger=core.BY_SCHEDULE,
            method=core.method_label(job["mode"]),
            source=job["source"],
            destination=job["destination"],
            details=f"Will run on {when.strftime(core.NICE_DT)}. Repeat: {job['repeat']}.{prot_note}",
        )
        self._trigger_excel_sync_async()
        self._save_settings()
        return {"ok": True, "schedule": self._schedule_info()}

    def cancel_schedule(self) -> dict:
        if not self._next_run:
            return {"ok": False, "error": "There is no pending schedule."}
        j = self._job or {}
        self._log.write(
            core.EV_SCHED_CANCEL,
            core.OK,
            trigger=core.BY_SCHEDULE,
            method=core.method_label(j.get("mode")),
            source=j.get("source", ""),
            destination=j.get("destination", ""),
            details=(
                f"The transfer that was set for {self._next_run.strftime(core.NICE_DT)} "
                "was cancelled by the user."
            ),
        )
        with self._lock:
            self._job = None
            self._next_run = None
            self._sched_password = ""
        self._trigger_excel_sync_async()
        self._save_settings()
        return {"ok": True, "schedule": self._schedule_info()}

    def start_restore(self, payload: dict) -> dict:
        if self._restoring:
            return {"ok": False, "error": "A restore is already running."}
        arc = str(payload.get("archive", "")).strip()
        use_def = bool(payload.get("use_default", False))
        pw = self._default_password if use_def else str(payload.get("password", ""))
        out_dir = str(payload.get("output_dir", "")).strip()
        if not arc or not os.path.isfile(arc):
            return {"ok": False, "error": "Please choose an existing .7z archive file."}
        if not pw:
            return {"ok": False, "error": "Please enter the password for this archive."}
        if not out_dir:
            return {"ok": False, "error": "Please choose an output folder."}

        self._restoring = True
        threading.Thread(
            target=self._restore_worker, args=(arc, pw, out_dir), daemon=True
        ).start()
        return {"ok": True}

    def save_default_password(self, pw: str, confirm: str) -> dict:
        if len(pw) < core.MIN_PASSWORD_LEN:
            return {
                "ok": False,
                "error": f"Default password must be at least {core.MIN_PASSWORD_LEN} characters.",
            }
        if pw != confirm:
            return {"ok": False, "error": "Passwords do not match."}
        self._default_password = pw
        self._save_settings()
        how = "encrypted with Windows DPAPI" if core.dpapi_available() else "session memory only"
        # Non-process event: Status/Method/From/To stay '—' (v1.4.3+ rule)
        self._log.write(
            core.EV_DEF_PW_SAVED,
            status=core.BLANK,
            details=f"Default Protection password was saved in Settings ({how}).",
        )
        self._trigger_excel_sync_async()
        return {"ok": True, "has_default_password": True}

    def clear_default_password(self) -> dict:
        if not self._default_password:
            return {"ok": True, "has_default_password": False}
        self._default_password = ""
        self._save_settings()
        self._log.write(
            core.EV_DEF_PW_CLEARED,
            status=core.BLANK,
            details="Default Protection password was cleared from Settings.",
        )
        self._trigger_excel_sync_async()
        return {"ok": True, "has_default_password": False}

    def get_log_rows(self, week: str = "", mode: str = "All activity", query: str = "") -> dict:
        selected = week or self._log.current_week_label
        rows = self._log.read_week(selected)

        last_finish = next(
            (r for r in reversed(rows) if r.get("What Happened") == core.EV_FINISH), None
        )
        if not last_finish:
            summary = {
                "has_run": False,
                "status": "INFO",
                "text": f"No transfers recorded for {selected}.",
                "details": "",
            }
        else:
            st = last_finish.get("Status", core.BLANK)
            summary = {
                "has_run": True,
                "status": st,
                "text": (
                    f"Last transfer ({selected}): {last_finish.get('Date')} {last_finish.get('Time')}  ·  "
                    f"{last_finish.get('Method')} via {last_finish.get('Triggered By')}"
                ),
                "details": last_finish.get("Details", ""),
            }

        q = (query or "").strip().lower()
        matched = []
        for r in rows:
            what = r.get("What Happened", "")
            status = r.get("Status", "")
            if mode == "Run summaries" and what not in (core.EV_FINISH, core.EV_ARC_RESTORED):
                continue
            if mode == "File details" and what not in core.FILE_EVENTS:
                continue
            if mode == "Problems only" and status not in core.PROBLEM_STATUSES:
                continue
            if q and q not in " ".join(str(v or "") for v in r.values()).lower():
                continue
            matched.append({k: (r.get(k) or core.BLANK) for k in core.LOG_FIELDS})

        shown = list(reversed(matched))[:2000]
        return {
            "rows": shown,
            "total": len(rows),
            "matched": len(matched),
            "shown": len(shown),
            "summary": summary,
            "weeks": self._log.list_weeks() + [core.ALL_WEEKS_LABEL],
            "active_week": self._log.current_week_label,
        }

    def export_report(self, week: str = "") -> dict:
        selected = week or self._log.current_week_label
        rows = self._log.read_week(selected)
        report_path = self._log.get_week_report_path(selected)
        source_label = (
            core.AUDIT_LOGS_DIR
            if selected == core.ALL_WEEKS_LABEL
            else self._log.get_week_csv_path(selected)
        )
        try:
            os.makedirs(os.path.dirname(report_path), exist_ok=True)
            with open(report_path, "w", encoding="utf-8") as f:
                f.write(
                    core.build_report_html(
                        rows, source_label, self._log.user, self._log.computer, week_label=selected
                    )
                )
            webbrowser.open(Path(report_path).as_uri())
            return {"ok": True, "path": report_path}
        except OSError as e:
            return {"ok": False, "error": f"Could not create the report: {e}"}

    def export_excel(self, week: str = "", scope: str = "weekly") -> dict:
        selected = week or self._log.current_week_label
        try:
            if scope == "daily" and hasattr(self._log, "export_daily_excel"):
                csv_path = self._log.get_week_csv_path(selected)
                ok, res = self._log.export_daily_excel(csv_path)
            else:
                try:
                    ok, res = self._log.export_excel(selected, include_daily=(scope != "weekly"))
                except TypeError:
                    ok, res = self._log.export_excel(selected)
        except Exception as e:
            return {"ok": False, "error": f"Could not create the Excel workbook: {core.explain_error(e)}"}
        if not ok:
            return {"ok": False, "error": res}
        try:
            _open_local_path(res)
        except Exception as e:
            return {"ok": False, "error": f"Excel file created at {res}, but could not open: {e}"}
        return {"ok": True, "path": res}

    def open_target(self, target: str, week: str = "") -> dict:
        selected = week or self._log.current_week_label
        if target == "csv":
            path = (
                self._log.path
                if selected == core.ALL_WEEKS_LABEL
                else self._log.get_week_csv_path(selected)
            )
        elif target == "week_dir":
            path = self._log.get_week_dir(selected)
        elif target == "root_dir":
            path = core.AUDIT_LOGS_DIR
        elif target == "active_week_dir":
            path = self._log.current_week_dir
        else:
            return {"ok": False, "error": "Unknown target."}

        if not os.path.exists(path):
            return {"ok": False, "error": f"File or folder does not exist yet:\n{path}"}
        try:
            _open_local_path(path)
            return {"ok": True}
        except Exception as e:
            return {"ok": False, "error": f"Could not open: {e}"}

    # ---------------- background workers ---------------- #
    def _start_transfer(self, job: dict, trigger: str, password: str):
        self._cancel.clear()
        self._running = True
        self._push("transfer_start", {"trigger": trigger})
        threading.Thread(
            target=self._transfer_worker, args=(job, trigger, password), daemon=True
        ).start()

    def _transfer_worker(self, job: dict, trigger: str, password: str):
        try:
            result = core.run_transfer(
                job,
                trigger,
                self._log,
                lambda d, t, n: self._push("transfer_progress", {"done": d, "total": t, "name": n}),
                self._cancel,
                password=password,
            )
        except Exception as e:
            err = core.explain_error(e)
            self._log.write(
                core.EV_FINISH,
                core.FAILED,
                trigger=trigger,
                method=core.method_label(job.get("mode")),
                source=job.get("source", ""),
                destination=job.get("destination", ""),
                details=f"The transfer stopped because of an error. {err}",
            )
            result = {"status": core.FAILED, "summary": err}

        self._running = False
        stamp = datetime.now().strftime("%I:%M:%S %p")
        # Push UI completion FIRST so a locked .xlsx never blocks UI completion
        self._push(
            "transfer_done",
            {
                "trigger": trigger,
                "status": result.get("status", ""),
                "summary": result.get("summary", ""),
                "line": f"{stamp}  ({trigger})  {result.get('status', '')} — {result.get('summary', '')}",
            },
        )
        self._refresh_excel_quietly()

    def _restore_worker(self, arc: str, pw: str, out_dir: str):
        try:
            result = core.run_restore(
                arc,
                pw,
                out_dir,
                self._log,
                lambda d, t, n: self._push("restore_progress", {"done": d, "total": t, "name": n}),
            )
        except Exception as e:
            result = {"status": core.FAILED, "summary": core.explain_error(e)}
        self._restoring = False
        self._push(
            "restore_done",
            {"status": result.get("status", ""), "summary": result.get("summary", "")},
        )
        self._refresh_excel_quietly()

    def _tick_loop(self):
        while not self._stop_ticker.wait(1.0):
            rolled = self._log.flush()
            if rolled:
                self._push(
                    "week_rolled",
                    {
                        "storage": self._storage_info(),
                        "weeks": self._log.list_weeks() + [core.ALL_WEEKS_LABEL],
                    },
                )
            if self._log.last_error:
                self._push(
                    "warn",
                    f"The audit log can't be saved right now (is '{os.path.basename(self._log.path)}' "
                    "open in Excel?). Entries are queued and will be saved once closed.",
                )
            else:
                self._push("warn", "")

            job_to_fire = None
            pw_to_fire = ""
            with self._lock:
                if self._next_run and self._job and datetime.now() >= self._next_run and not self._running:
                    job_to_fire = dict(self._job)
                    pw_to_fire = self._sched_password if job_to_fire.get("protect") else ""
                    delta = core.REPEAT_DELTAS.get(job_to_fire.get("repeat", "Once"))
                    if delta is None:
                        self._job, self._next_run, self._sched_password = None, None, ""
                    else:
                        nxt = self._next_run + delta
                        while nxt <= datetime.now():
                            nxt += delta
                        self._next_run = nxt
            if job_to_fire:
                self._save_settings()
                self._push("schedule_update", self._schedule_info())
                self._start_transfer(job_to_fire, core.BY_SCHEDULE, pw_to_fire)


def main():
    html_path = resource_path(os.path.join("ui", "index.html"))
    with open(html_path, "r", encoding="utf-8") as f:
        html_content = f.read()

    api = BridgeApi()
    window = webview.create_window(
        f"{core.APP_NAME}  v{core.APP_VERSION}",
        html=html_content,
        js_api=api,
        width=1200,
        height=860,
        min_size=(960, 700),
        background_color="#fafafa",
    )
    api._attach_window(window)
    webview.start(debug=False)


if __name__ == "__main__":
    main()