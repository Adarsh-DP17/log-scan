"""Linux auth.log: SSH brute force -> login -> sudo cat /etc/shadow -> new account -> USB.

The output for a given seed is identical to the Phase 1 generator, so earlier tests still hold.
"""
import random
from datetime import datetime, timedelta, timezone

from .base import Scenario

HOST = "web01"
USERS = ["alice", "bob", "deploy"]
OFFICE_IPS = ["10.0.0.11", "10.0.0.12", "10.0.0.20"]
ATTACKER = "203.0.113.45"


def _ts(t: datetime) -> str:
    return t.strftime("%b %e %H:%M:%S")


def scenario(seed: int = 7) -> Scenario:
    rnd = random.Random(seed)
    t = datetime(2026, 11, 28, 8, 0, 0)
    lines: list[str] = []
    truth: dict[int, dict] = {}
    stages: dict[str, list[int]] = {}
    pid = 1000

    def add(proc, msg, step=0, *, event_type, user=None, ip=None, stage=None):
        nonlocal t, pid
        t += timedelta(seconds=step or rnd.randint(30, 900))
        pid += rnd.randint(1, 40)
        lines.append(f"{_ts(t)} {HOST} {proc}[{pid}]: {msg}")
        n = len(lines)
        truth[n] = {"timestamp_utc": t.replace(tzinfo=timezone.utc), "host": HOST, "user": user,
                    "event_type": event_type, "process": proc, "process_id": pid, "source_ip": ip}
        if stage:
            stages.setdefault(stage, []).append(n)

    for _ in range(60):
        u, ip = rnd.choice(USERS), rnd.choice(OFFICE_IPS)
        add("sshd", f"Accepted publickey for {u} from {ip} port {rnd.randint(40000, 65000)} ssh2",
            event_type="auth_success", user=u, ip=ip)
        add("sshd", f"pam_unix(sshd:session): session opened for user {u}(uid=1000) by (uid=0)", 2,
            event_type="session_open", user=u)
        if rnd.random() < 0.3:
            add("sudo", f"   {u} : TTY=pts/0 ; PWD=/home/{u} ; USER=root ; COMMAND=/usr/bin/systemctl status nginx", 40,
                event_type="privilege_escalation", user=u)
        add("sshd", f"pam_unix(sshd:session): session closed for user {u}", rnd.randint(300, 3000),
            event_type="session_close", user=u)

    t = datetime(2026, 11, 29, 2, 13, 0)
    for _ in range(25):
        add("sshd", f"Failed password for admin from {ATTACKER} port {rnd.randint(40000, 65000)} ssh2",
            rnd.randint(1, 4), event_type="auth_failure", user="admin", ip=ATTACKER, stage="brute_force")
    add("sshd", f"Accepted password for admin from {ATTACKER} port 51022 ssh2", 3,
        event_type="auth_success", user="admin", ip=ATTACKER, stage="initial_access")
    add("sshd", "pam_unix(sshd:session): session opened for user admin(uid=1001) by (uid=0)", 1,
        event_type="session_open", user="admin", stage="initial_access")
    add("sudo", "   admin : TTY=pts/1 ; PWD=/home/admin ; USER=root ; COMMAND=/bin/cat /etc/shadow", 50,
        event_type="privilege_escalation", user="admin", stage="credential_access")
    add("useradd", "new user: name=svc-backup, UID=1002, GID=1002, home=/home/svc-backup, shell=/bin/bash", 30,
        event_type="user_created", user="svc-backup", stage="persistence")
    add("kernel", "usb 1-1.2: new high-speed USB device number 5 using xhci_hcd", 120,
        event_type="device_connected", stage="device")
    add("sshd", "pam_unix(sshd:session): session closed for user admin", 400,
        event_type="session_close", user="admin", stage="exit")

    lines.append("this line is not syslog")  # deliberate parse error

    order = ["brute_force", "initial_access", "credential_access", "persistence", "device", "exit"]
    stage_list = [{"name": s, "lines": stages[s]} for s in order]
    return Scenario(
        name="ssh_bruteforce",
        title="SSH brute force on web01",
        description="Linux auth.log: 25 failed SSH logins from 203.0.113.45, a successful login as admin, "
                    "sudo cat /etc/shadow, a new account svc-backup and a USB device, among normal logins.",
        filename="auth_synthetic.log",
        lines=lines,
        truth=truth,
        malicious={n for s in stage_list for n in s["lines"]},
        stages=stage_list,
        expected_detectors=["brute_force", "brute_force_success", "sensitive_privileged_command",
                            "account_created", "usb_device_connected", "isolation_forest", "correlator"],
        file_mtime=datetime(2026, 12, 1, tzinfo=timezone.utc),
    )


def generate(seed: int = 7) -> list[str]:
    """Phase 1 interface: just the lines."""
    return scenario(seed).lines
