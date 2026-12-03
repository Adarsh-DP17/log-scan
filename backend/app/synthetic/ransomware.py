"""Ransomware on a finance workstation (PRD 7.2), as Windows JSON Lines.

Story (WS-FIN-03, user jdoe, Wednesday 09:40 UTC): a macro document from Outlook starts
encoded PowerShell, which contacts a C2 server, drops svch0st.exe, installs it as a service,
deletes shadow copies, disables recovery, encrypts ~300 files, drops a ransom note and
clears the Security log. Four other finance users work normally all week.
"""
import random
from datetime import datetime, timedelta, timezone

from .base import Scenario
from .windows import EXPLORER, WinLog, normal_workday

USERS = {"WS-FIN-01": "asmith", "WS-FIN-02": "rkhan", "WS-FIN-03": "jdoe", "WS-FIN-04": "lchen",
         "WS-FIN-05": "mgarcia"}
DAYS = [datetime(2026, 11, d) for d in (23, 24, 25, 26)]
C2_IP, C2_DOMAIN = "198.51.100.23", "cdn-update-check.com"
POWERSHELL = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"
WORD = "C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE"
OUTLOOK = "C:\\Program Files\\Microsoft Office\\root\\Office16\\OUTLOOK.EXE"


def scenario(seed: int = 7) -> Scenario:
    rnd = random.Random(seed)
    log = WinLog()
    ips = {h: f"10.20.0.{11 + i}" for i, h in enumerate(USERS)}
    for day in DAYS:
        for host, user in USERS.items():
            normal_workday(log, rnd, host, user, ips[host], day)

    host, user = "WS-FIN-03", "jdoe"
    drop = f"C:\\Users\\{user}\\AppData\\Local\\Temp\\svch0st.exe"
    t = datetime(2026, 11, 25, 9, 40, 5) + timedelta(seconds=rnd.randint(0, 120))
    s = lambda sec: t + timedelta(seconds=sec)  # noqa: E731

    log.process(s(0), host, user, WORD, f'"{WORD}" /n "C:\\Users\\{user}\\Downloads\\Invoice_8841.docm"',
                OUTLOOK, rnd, stage="initial_access")
    log.process(s(40), host, user, POWERSHELL,
                "powershell.exe -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBi",
                WORD, rnd, stage="execution")
    log.dns(s(45), host, user, POWERSHELL, C2_DOMAIN, stage="command_and_control")
    log.network(s(46), host, user, POWERSHELL, ips[host], C2_IP, 443, stage="command_and_control")
    log.file_create(s(60), host, user, POWERSHELL, drop, stage="payload")
    log.process(s(70), host, user, drop, f'"{drop}"', POWERSHELL, rnd, stage="payload")
    log.service(s(90), host, "WinUpdateSvc", drop, stage="persistence")
    log.process(s(600), host, user, "C:\\Windows\\System32\\vssadmin.exe", "vssadmin.exe delete shadows /all /quiet",
                drop, rnd, stage="defense_evasion")
    log.process(s(620), host, user, "C:\\Windows\\System32\\bcdedit.exe",
                "bcdedit.exe /set {default} recoveryenabled no", drop, rnd, stage="defense_evasion")
    folders = ["Documents\\Finance", "Documents\\Reports", "Desktop", "Documents\\Contracts"]
    exts = ["xlsx", "docx", "pdf", "csv", "pptx"]
    for i in range(300):
        path = f"C:\\Users\\{user}\\{rnd.choice(folders)}\\file_{i:03d}.{rnd.choice(exts)}.locked"
        log.file_create(s(660 + i * 0.4), host, user, drop, path, stage="impact")
    log.file_create(s(800), host, user, drop, f"C:\\Users\\{user}\\Desktop\\README_RESTORE_FILES.txt", stage="impact")
    log.log_cleared(s(900), host, user, stage="anti_forensics")

    lines, truth, stages = log.render()
    order = ["initial_access", "execution", "command_and_control", "payload", "persistence",
             "defense_evasion", "impact", "anti_forensics"]
    stage_list = [{"name": n, "lines": stages[n]} for n in order]
    return Scenario(
        name="ransomware",
        title="Ransomware on WS-FIN-03",
        description="Windows Security/System/Sysmon events (JSON Lines) for 5 finance workstations over 4 days. "
                    "On day 3, jdoe opens a macro document that leads to encoded PowerShell, C2, a dropped "
                    "payload installed as a service, shadow-copy deletion, ~300 encrypted files and a cleared log.",
        filename="ransomware_ws-fin-03.jsonl",
        lines=lines, truth=truth,
        malicious={n for st in stage_list for n in st["lines"]},
        stages=stage_list,
        expected_detectors=["suspicious_process_execution", "service_installed", "file_activity_burst",
                            "audit_log_cleared", "isolation_forest", "correlator"],
    )
