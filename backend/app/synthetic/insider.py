"""Insider threat: confidential files copied to a USB drive (PRD 7.1), as Windows JSON Lines.

Story (WS-HR-03, user mlee, Thursday 22:10 UTC): an after-hours logon, 45 payroll files opened
on the HR share, a USB stick connected, the same 45 files written to E:, and a 7-Zip archive
created on the stick. Four HR users work normally; one of them (tbrown) legitimately copies
3 files to a USB stick during the day, a deliberate benign look-alike.
"""
import random
from datetime import datetime, timedelta

from .base import Scenario
from .windows import EXPLORER, WinLog, normal_workday

USERS = {"WS-HR-01": "pnair", "WS-HR-02": "tbrown", "WS-HR-03": "mlee", "WS-HR-04": "ksato"}
DAYS = [datetime(2026, 11, d) for d in (23, 24, 25, 26, 27)]
SHARE = ["\\\\fs01\\HR\\Policies\\leave_policy.pdf", "\\\\fs01\\HR\\Policies\\code_of_conduct.pdf",
         "\\\\fs01\\HR\\Templates\\offer_letter.docx", "\\\\fs01\\HR\\Templates\\review_form.docx",
         "\\\\fs01\\HR\\Onboarding\\checklist.xlsx", "\\\\fs01\\HR\\Confidential\\Payroll_2026_03.xlsx"]
SEVENZIP = "C:\\Program Files\\7-Zip\\7z.exe"


def scenario(seed: int = 7) -> Scenario:
    rnd = random.Random(seed)
    log = WinLog()
    ips = {h: f"10.30.0.{21 + i}" for i, h in enumerate(USERS)}
    for day in DAYS:
        for host, user in USERS.items():
            normal_workday(log, rnd, host, user, ips[host], day, share_files=SHARE)

    # benign look-alike: daytime USB use with a few files
    b = datetime(2026, 11, 24, 14, 5) + timedelta(minutes=rnd.randint(0, 40))
    log.device(b, "WS-HR-02", "Kingston DataTraveler USB Device")
    for i in range(3):
        log.file_create(b + timedelta(seconds=30 + i * 5), "WS-HR-02", "tbrown", EXPLORER,
                        f"E:\\training\\onboarding_slides_{i}.pptx")

    host, user = "WS-HR-03", "mlee"
    t = datetime(2026, 11, 26, 22, 10) + timedelta(seconds=rnd.randint(0, 300))
    s = lambda sec: t + timedelta(seconds=sec)  # noqa: E731
    log.logon(s(0), host, user, stage="after_hours_logon")
    files = [f"Payroll_2026_{m:02d}_{dept}.xlsx" for m in range(1, 10) for dept in ("FIN", "HR", "IT", "OPS", "SALES")]
    for i, f in enumerate(files):
        log.file_access(s(120 + i * 4), host, user, f"\\\\fs01\\HR\\Confidential\\{f}", stage="collection")
    log.device(s(330), host, "SanDisk Ultra USB 3.0 USB Device", stage="device")
    for i, f in enumerate(files):
        log.file_create(s(380 + i * 3), host, user, EXPLORER, f"E:\\export\\{f}", stage="exfiltration")
    log.process(s(540), host, user, SEVENZIP, f'"{SEVENZIP}" a E:\\hr_backup.7z E:\\export\\*', EXPLORER, rnd,
                stage="exfiltration")
    log.file_create(s(560), host, user, SEVENZIP, "E:\\hr_backup.7z", stage="exfiltration")
    log.logoff(s(1260), host, user, stage="exit")

    lines, truth, stages = log.render()
    order = ["after_hours_logon", "collection", "device", "exfiltration", "exit"]
    stage_list = [{"name": n, "lines": stages[n]} for n in order]
    return Scenario(
        name="insider_usb",
        title="Payroll files copied to USB on WS-HR-03",
        description="Windows Security/Sysmon events (JSON Lines) for 4 HR workstations over 5 days. On day 4 at "
                    "22:10, mlee logs on, opens 45 confidential payroll files on the HR share, connects a USB "
                    "stick, copies the files to E: and zips them. Includes a benign daytime USB copy by tbrown.",
        filename="insider_ws-hr-03.jsonl",
        lines=lines, truth=truth,
        malicious={n for st in stage_list for n in st["lines"]},
        stages=stage_list,
        expected_detectors=["off_hours_login", "usb_device_connected", "removable_media_copy",
                            "isolation_forest", "correlator"],
    )
