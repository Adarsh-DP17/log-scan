"""Generate a synthetic Linux auth.log with a small embedded incident.

Story: normal logins all day, then an SSH brute-force from 203.0.113.45 against
'admin', a successful login, sudo to read /etc/shadow, a new user, and a USB device.

Usage:  python samples/generate_auth_log.py --out samples/auth_synthetic.log --seed 7
"""
import argparse
import random
from datetime import datetime, timedelta

HOST = "web01"
USERS = ["alice", "bob", "deploy"]
OFFICE_IPS = ["10.0.0.11", "10.0.0.12", "10.0.0.20"]
ATTACKER = "203.0.113.45"


def ts(t: datetime) -> str:
    return t.strftime("%b %e %H:%M:%S")


def generate(seed: int) -> list[str]:
    rnd = random.Random(seed)
    t = datetime(2026, 11, 28, 8, 0, 0)
    lines: list[str] = []
    pid = 1000

    def add(proc: str, msg: str, step: int = 0):
        nonlocal t, pid
        t += timedelta(seconds=step or rnd.randint(30, 900))
        pid += rnd.randint(1, 40)
        lines.append(f"{ts(t)} {HOST} {proc}[{pid}]: {msg}")

    # Normal daytime activity
    for _ in range(60):
        u, ip = rnd.choice(USERS), rnd.choice(OFFICE_IPS)
        add("sshd", f"Accepted publickey for {u} from {ip} port {rnd.randint(40000, 65000)} ssh2")
        add("sshd", f"pam_unix(sshd:session): session opened for user {u}(uid=1000) by (uid=0)", 2)
        if rnd.random() < 0.3:
            add("sudo", f"   {u} : TTY=pts/0 ; PWD=/home/{u} ; USER=root ; COMMAND=/usr/bin/systemctl status nginx", 40)
        add("sshd", f"pam_unix(sshd:session): session closed for user {u}", rnd.randint(300, 3000))

    # Incident: brute force at night
    t = datetime(2026, 11, 29, 2, 13, 0)
    for _ in range(25):
        add("sshd", f"Failed password for admin from {ATTACKER} port {rnd.randint(40000, 65000)} ssh2",
            rnd.randint(1, 4))
    add("sshd", f"Accepted password for admin from {ATTACKER} port 51022 ssh2", 3)
    add("sshd", "pam_unix(sshd:session): session opened for user admin(uid=1001) by (uid=0)", 1)
    add("sudo", "   admin : TTY=pts/1 ; PWD=/home/admin ; USER=root ; COMMAND=/bin/cat /etc/shadow", 50)
    add("useradd", "new user: name=svc-backup, UID=1002, GID=1002, home=/home/svc-backup, shell=/bin/bash", 30)
    add("kernel", "usb 1-1.2: new high-speed USB device number 5 using xhci_hcd", 120)
    add("sshd", "pam_unix(sshd:session): session closed for user admin", 400)

    # One deliberately malformed line so parse-error handling is exercised
    lines.append("this line is not syslog")
    return lines


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="samples/auth_synthetic.log")
    ap.add_argument("--seed", type=int, default=7)
    args = ap.parse_args()
    data = generate(args.seed)
    with open(args.out, "w") as f:
        f.write("\n".join(data) + "\n")
    print(f"Wrote {len(data)} lines to {args.out}")
