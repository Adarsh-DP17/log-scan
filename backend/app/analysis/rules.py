"""Rule-based detections (PRD 10.1): explicit, testable rules for known patterns.

Every rule returns Drafts whose explanation says exactly what logic fired, with which
thresholds, and which events triggered it. Add a rule by writing a function and listing it in RULES.
"""
import re
from collections import defaultdict
from collections.abc import Callable
from datetime import timedelta

from .base import AnalysisParams, Draft, Ev, entities_of, time_range

FAILED_LOGIN = {"auth_failure", "logon_failure"}
SUCCESS_LOGIN = {"auth_success", "logon_success"}
FILE_EVENTS = {"file_create", "file_delete", "file_access", "file_time_changed", "file_stream_created"}

SENSITIVE_COMMANDS = [
    (r"/etc/shadow|/etc/gshadow", "reads or edits password hashes"),
    (r"/etc/sudoers", "changes sudo permissions"),
    (r"\b(useradd|adduser|usermod|passwd)\b", "creates or changes accounts"),
    (r"\b(curl|wget)\b.*\|\s*(ba)?sh", "downloads and runs a script"),
    (r"base64\s+(-d|--decode)", "decodes hidden content"),
    (r"\bchmod\s+[0-7]*7[0-7]*7\b|\bchmod\s+\+s\b", "makes files world-writable or setuid"),
    (r"\b(nc|ncat|netcat)\b.*-e", "opens a reverse shell"),
    (r"\b(history\s+-c|rm\s+.*\.bash_history|shred)\b", "removes traces"),
]


SUSPICIOUS_PROCESSES = [
    # (pattern on command line / image, why, severity)
    (r"vssadmin(\.exe)?\s+delete\s+shadows|wmic(\.exe)?\s+shadowcopy\s+delete", "deletes volume shadow copies (ransomware prep)", "critical"),
    (r"bcdedit(\.exe)?\s+/set\s+.*recoveryenabled\s+no", "disables Windows recovery", "high"),
    (r"wbadmin(\.exe)?\s+delete\s+(catalog|systemstatebackup)", "deletes backups", "high"),
    (r"powershell(\.exe)?\b.*\s-(e|en|enc|encodedcommand)\s", "runs encoded (hidden) PowerShell", "high"),
    (r"certutil(\.exe)?\b.*-urlcache", "downloads a file with certutil", "high"),
    (r"\\(AppData\\Local\\Temp|Users\\Public)\\[^\\]+\.exe", "runs a program from a temp/public folder", "medium"),
]
OFFICE_APPS = re.compile(r"\\(WINWORD|EXCEL|POWERPNT|OUTLOOK)\.EXE$", re.I)
SHELLS = re.compile(r"\\(cmd|powershell|pwsh|wscript|cscript|mshta)\.exe$", re.I)
REMOVABLE = re.compile(r"^[D-Z]:\\", re.I)


def _draft(rule_id: str, title: str, severity: str, logic: str, trigger: list[Ev], *,
           context: list[Ev] = (), details: dict | None = None, limitation: str | None = None) -> Draft:
    first, last = time_range([*trigger, *context])
    expl = {"rule": rule_id, "logic": logic, **(details or {})}
    if limitation:
        expl["limitation"] = limitation
    return Draft(
        kind="rule", detector=rule_id, detector_version="1.0.0", title=title, severity=severity,
        explanation=expl,
        events=[(e.event_id, "trigger") for e in trigger] + [(e.event_id, "context") for e in context],
        first_seen=first, last_seen=last, entities=entities_of([*trigger, *context]),
        times=sorted(e.ts for e in [*trigger, *context] if e.ts),
    )


def brute_force(events: list[Ev], p: AnalysisParams) -> list[Draft]:
    """N+ failed logins from one source inside a short window; escalates if a success follows."""
    window = timedelta(minutes=p.brute_force_window_minutes)
    by_source: dict[tuple, list[Ev]] = defaultdict(list)
    for e in events:
        if e.event_type in FAILED_LOGIN and e.ts:
            key = ("source_ip", e.source_ip) if e.source_ip else ("user", e.user)
            if key[1]:
                by_source[key].append(e)

    out: list[Draft] = []
    for (key_type, key), fails in by_source.items():
        fails.sort(key=lambda e: e.ts)
        i = 0
        while i < len(fails):
            # grow a cluster while consecutive failures stay within the window of each other
            j = i
            while j + 1 < len(fails) and fails[j + 1].ts - fails[j].ts <= window:
                j += 1
            cluster = fails[i:j + 1]
            # does any window-sized slice of the cluster reach the threshold?
            peak, lo = 0, 0
            for hi in range(len(cluster)):
                while cluster[hi].ts - cluster[lo].ts > window:
                    lo += 1
                peak = max(peak, hi - lo + 1)
            if peak >= p.brute_force_threshold:
                targets = sorted({e.user for e in cluster if e.user})
                details = {"grouped_by": key_type, key_type: key, "failed_attempts": len(cluster),
                           "peak_in_window": peak, "threshold": p.brute_force_threshold,
                           "window_minutes": p.brute_force_window_minutes, "target_accounts": targets}
                out.append(_draft(
                    "brute_force", f"{len(cluster)} failed logins from {key}", "high",
                    f"At least {p.brute_force_threshold} failed logins from the same {key_type} "
                    f"within {p.brute_force_window_minutes} minutes.", cluster, details=details))

                # success from the same source shortly after (or during) the burst
                limit = cluster[-1].ts + timedelta(minutes=p.brute_force_success_minutes)
                hits = [e for e in events if e.event_type in SUCCESS_LOGIN and e.ts
                        and cluster[0].ts <= e.ts <= limit
                        and (e.source_ip == key if key_type == "source_ip" else e.user == key)]
                if hits:
                    out.append(_draft(
                        "brute_force_success", f"Successful login from {key} after {len(cluster)} failures",
                        "critical",
                        f"A successful login from the same {key_type} within "
                        f"{p.brute_force_success_minutes} minutes of a brute-force burst.",
                        hits, context=cluster,
                        details={**details, "successful_accounts": sorted({e.user for e in hits if e.user})},
                        limitation="Suggests guessed or stolen credentials; confirm with the account owner "
                                   "and session activity."))
            i = j + 1
    return out


def sensitive_privileged_command(events: list[Ev], p: AnalysisParams) -> list[Draft]:
    out = []
    for e in events:
        if e.event_type != "privilege_escalation":
            continue
        cmd = (e.extra or {}).get("command", "")
        matched = [why for pattern, why in SENSITIVE_COMMANDS if re.search(pattern, cmd)]
        if matched:
            out.append(_draft(
                "sensitive_privileged_command", f"{e.user or 'Unknown user'} ran a sensitive command as root",
                "high", "A privileged (sudo) command matched a known-sensitive pattern.", [e],
                details={"command": cmd, "why": matched}))
    return out


def account_created(events: list[Ev], p: AnalysisParams) -> list[Draft]:
    return [_draft("account_created", f"New account created: {e.user or 'unknown'}", "medium",
                   "A user account was created.", [e], details={"new_account": e.user},
                   limitation="Often legitimate admin work; check it against change records.")
            for e in events if e.event_type == "user_created"]


def audit_log_cleared(events: list[Ev], p: AnalysisParams) -> list[Draft]:
    return [_draft("audit_log_cleared", f"Security log cleared on {e.host or 'unknown host'}", "critical",
                   "The Windows security audit log was cleared (event 1102).", [e],
                   limitation="Events before this point may be missing from the evidence.")
            for e in events if e.event_type == "audit_log_cleared"]


def service_installed(events: list[Ev], p: AnalysisParams) -> list[Draft]:
    return [_draft("service_installed", f"Service installed on {e.host or 'unknown host'}", "medium",
                   "A new Windows service was installed (event 7045), a common persistence method.", [e],
                   details={"data": (e.extra or {}).get("data")})
            for e in events if e.event_type == "service_installed"]


def file_activity_burst(events: list[Ev], p: AnalysisParams) -> list[Draft]:
    """Many file writes/deletes by one process in a short time: a ransomware indicator (PRD 7.2)."""
    window = timedelta(seconds=p.file_burst_window_seconds)
    groups: dict[tuple, list[Ev]] = defaultdict(list)
    for e in events:
        if e.event_type in FILE_EVENTS and e.ts:
            groups[(e.host, e.process or e.user)].append(e)
    out = []
    for (host, actor), evs in groups.items():
        evs.sort(key=lambda e: e.ts)
        lo, best = 0, (0, 0, 0)
        for hi in range(len(evs)):
            while evs[hi].ts - evs[lo].ts > window:
                lo += 1
            if hi - lo + 1 > best[0]:
                best = (hi - lo + 1, lo, hi)
        n, lo, hi = best
        if n >= p.file_burst_threshold:
            burst = evs[lo:hi + 1]
            exts = sorted({f.file_path.rsplit(".", 1)[-1].lower() for f in burst
                           if f.file_path and "." in f.file_path})
            out.append(_draft(
                "file_activity_burst", f"{n} file operations in {p.file_burst_window_seconds}s by {actor}", "high",
                f"At least {p.file_burst_threshold} file events by one process/user within "
                f"{p.file_burst_window_seconds} seconds.", burst,
                details={"host": host, "actor": actor, "count": n, "threshold": p.file_burst_threshold,
                         "extensions": exts[:20]},
                limitation="Backups, installers and builds also touch many files; check the process."))
    return out


def off_hours_login(events: list[Ev], p: AnalysisParams) -> list[Draft]:
    """Successful logins outside business hours, grouped per user per day."""
    groups: dict[tuple, list[Ev]] = defaultdict(list)
    for e in events:
        if e.event_type in SUCCESS_LOGIN and e.ts and not (p.business_hours_start <= e.ts.hour < p.business_hours_end):
            groups[(e.user, e.ts.date())].append(e)
    out = []
    for (user, day), evs in groups.items():
        conf = sorted({e.timestamp_confidence for e in evs})
        out.append(_draft(
            "off_hours_login", f"{user or 'Unknown user'} logged in outside business hours on {day}", "low",
            f"Successful login outside {p.business_hours_start:02d}:00-{p.business_hours_end:02d}:00 UTC.", evs,
            details={"logins": len(evs), "timestamp_confidence": conf},
            limitation="Hours are judged in UTC. If the log's real timezone is unknown "
                       "(timestamp_confidence 'inferred'), this may be wrong."))
    return out


def usb_device_connected(events: list[Ev], p: AnalysisParams) -> list[Draft]:
    return [_draft("usb_device_connected", f"USB/external device connected on {e.host or 'unknown host'}", "low",
                   "An external or USB device was connected.", [e],
                   limitation="A device connection alone does not prove files were copied (PRD 7.1). "
                              "Look for file and process activity around the same time.")
            for e in events if e.event_type == "device_connected"]


def suspicious_process_execution(events: list[Ev], p: AnalysisParams) -> list[Draft]:
    """Command lines used by ransomware and malware loaders; Office apps starting a shell."""
    sev_rank = ["low", "medium", "high", "critical"]
    out = []
    for e in events:
        if e.event_type != "process_creation":
            continue
        data = (e.extra or {}).get("data") or {}
        cmd = data.get("CommandLine") or e.process or ""
        parent = data.get("ParentImage") or ""
        hits = [(why, sev) for pattern, why, sev in SUSPICIOUS_PROCESSES if re.search(pattern, cmd, re.I)]
        if OFFICE_APPS.search(parent) and SHELLS.search(e.process or ""):
            hits.append(("an Office application started a shell (typical of malicious macros)", "high"))
        if hits:
            severity = max((s for _, s in hits), key=sev_rank.index)
            name = (e.process or "?").rsplit("\\", 1)[-1]
            out.append(_draft(
                "suspicious_process_execution", f"Suspicious process on {e.host or '?'}: {name}", severity,
                "A process command line or parent/child pair matched a known-malicious pattern.", [e],
                details={"command_line": cmd[:500], "parent": parent, "why": [w for w, _ in hits]}))
    return out


def removable_media_copy(events: list[Ev], p: AnalysisParams) -> list[Draft]:
    """Files written to a removable drive soon after a device connects (PRD 7.1).
    Needs corroboration on purpose: a device connection alone is only 'usb_device_connected'."""
    window = timedelta(minutes=p.removable_copy_window_minutes)
    devices = [e for e in events if e.event_type == "device_connected" and e.ts]
    writes = [e for e in events if e.event_type == "file_create" and e.ts and e.file_path
              and REMOVABLE.match(e.file_path)]
    out = []
    for d in devices:
        copied = [w for w in writes if w.host == d.host and d.ts <= w.ts <= d.ts + window]
        if len(copied) >= p.removable_copy_min_files:
            exts = sorted({w.file_path.rsplit(".", 1)[-1].lower() for w in copied if "." in w.file_path})
            users = sorted({w.user for w in copied if w.user})
            out.append(_draft(
                "removable_media_copy", f"{len(copied)} files written to removable drive on {d.host}", "high",
                f"At least {p.removable_copy_min_files} files written to a non-system drive letter within "
                f"{p.removable_copy_window_minutes} minutes of a device connecting.", copied, context=[d],
                details={"files": len(copied), "users": users, "extensions": exts[:20],
                         "device": ((d.extra or {}).get("data") or {}).get("DeviceDescription"),
                         "examples": [w.file_path for w in copied[:5]]},
                limitation="Drive letters are assumed to be removable when not C:. Confirm the device and "
                           "whether the copy was authorised; it shows files were written, not why."))
    return out


RULES: list[tuple[Callable[[list[Ev], AnalysisParams], list[Draft]], str]] = [
    (brute_force, "Burst of failed logins from one source; critical if a success follows"),
    (sensitive_privileged_command, "sudo command touching password files, accounts, or shell tricks"),
    (account_created, "New user account"),
    (audit_log_cleared, "Windows security log cleared (1102)"),
    (service_installed, "New Windows service (7045)"),
    (file_activity_burst, "Many file operations by one process in a short time (ransomware indicator)"),
    (off_hours_login, "Successful login outside business hours"),
    (usb_device_connected, "USB or external device connected"),
    (suspicious_process_execution, "Shadow-copy deletion, encoded PowerShell, recovery disabled, Office spawning a shell"),
    (removable_media_copy, "Files written to a USB/removable drive right after it was connected"),
]


def run_rules(events: list[Ev], p: AnalysisParams) -> list[Draft]:
    drafts: list[Draft] = []
    for fn, _ in RULES:
        drafts.extend(fn(events, p))
    return drafts
