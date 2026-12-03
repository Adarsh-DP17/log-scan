"""Builds Windows events as JSON Lines, with ground truth for each line.

Events are written grouped by channel (Security, System, Sysmon), each channel in time order,
the way exports from several logs are usually concatenated. So the file is NOT in overall
time order, and the platform has to sort by timestamp to rebuild the timeline.
"""
import json
from datetime import datetime, timezone

DOMAIN = "CORP"
SECURITY = ("Security", "Microsoft-Windows-Security-Auditing", 0)
SYSTEM = ("System", "Service Control Manager", 4)
SYSMON = ("Microsoft-Windows-Sysmon/Operational", "Microsoft-Windows-Sysmon", 4)
EVENTLOG = ("Security", "Microsoft-Windows-Eventlog", 4)


class WinLog:
    def __init__(self):
        self.events: list[dict] = []
        self._pid = 4000

    def _add(self, t: datetime, host: str, chan: tuple, event_id: int, data: dict, truth: dict,
             stage: str | None, exec_pid: int = 4):
        self.events.append({
            "t": t, "channel": chan, "obj": {
                "EventID": event_id,
                "TimeCreated": t.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z",
                "Computer": host,
                "Channel": chan[0],
                "Provider": chan[1],
                "Level": chan[2],
                "ProcessID": str(exec_pid),
                "EventData": data,
            },
            "truth": {"timestamp_utc": t.replace(tzinfo=timezone.utc), "host": host, **truth},
            "stage": stage,
        })

    def next_pid(self, rnd) -> int:
        self._pid += rnd.randint(4, 400)
        return self._pid

    # ---- Security log ----
    def logon(self, t, host, user, ip="-", logon_type=2, stage=None):
        self._add(t, host, SECURITY, 4624,
                  {"TargetUserName": user, "TargetDomainName": DOMAIN, "LogonType": str(logon_type),
                   "IpAddress": ip, "ProcessName": "-"},
                  {"event_type": "logon_success", "user": user, "source_ip": None if ip == "-" else ip},
                  stage, exec_pid=636)

    def logoff(self, t, host, user, stage=None):
        self._add(t, host, SECURITY, 4634, {"TargetUserName": user, "TargetDomainName": DOMAIN, "LogonType": "2"},
                  {"event_type": "logoff", "user": user}, stage, exec_pid=636)

    def file_access(self, t, host, user, path, process="C:\\Windows\\explorer.exe", stage=None):
        self._add(t, host, SECURITY, 4663,
                  {"SubjectUserName": user, "SubjectDomainName": DOMAIN, "ObjectType": "File",
                   "ObjectName": path, "ProcessName": process, "AccessMask": "0x1"},
                  {"event_type": "file_access", "user": user, "file_path": path, "process": process},
                  stage, exec_pid=4)

    def device(self, t, host, description, stage=None):
        self._add(t, host, SECURITY, 6416,
                  {"SubjectUserName": "SYSTEM", "DeviceDescription": description,
                   "ClassName": "DiskDrive", "DeviceId": "USBSTOR\\Disk&Ven_SanDisk&Prod_Ultra"},
                  {"event_type": "device_connected", "user": "SYSTEM"}, stage, exec_pid=4)

    def log_cleared(self, t, host, user, stage=None):
        self._add(t, host, EVENTLOG, 1102, {"SubjectUserName": user, "SubjectDomainName": DOMAIN},
                  {"event_type": "audit_log_cleared", "user": user}, stage, exec_pid=1024)

    # ---- System log ----
    def service(self, t, host, name, image_path, stage=None):
        self._add(t, host, SYSTEM, 7045,
                  {"ServiceName": name, "ImagePath": image_path, "ServiceType": "user mode service",
                   "StartType": "auto start", "AccountName": "LocalSystem"},
                  {"event_type": "service_installed"}, stage, exec_pid=712)

    # ---- Sysmon ----
    def process(self, t, host, user, image, cmdline, parent, rnd, stage=None):
        pid = self.next_pid(rnd)
        self._add(t, host, SYSMON, 1,
                  {"Image": image, "CommandLine": cmdline, "ParentImage": parent, "ProcessId": str(pid),
                   "User": f"{DOMAIN}\\{user}"},
                  {"event_type": "process_creation", "user": user, "process": image, "process_id": pid},
                  stage, exec_pid=3100)
        return pid

    def file_create(self, t, host, user, image, path, stage=None):
        self._add(t, host, SYSMON, 11,
                  {"Image": image, "TargetFilename": path, "User": f"{DOMAIN}\\{user}"},
                  {"event_type": "file_create", "user": user, "process": image, "file_path": path},
                  stage, exec_pid=3100)

    def dns(self, t, host, user, image, query, stage=None):
        self._add(t, host, SYSMON, 22, {"Image": image, "QueryName": query, "User": f"{DOMAIN}\\{user}"},
                  {"event_type": "dns_query", "user": user, "process": image}, stage, exec_pid=3100)

    def network(self, t, host, user, image, src, dst, port, stage=None):
        self._add(t, host, SYSMON, 3,
                  {"Image": image, "User": f"{DOMAIN}\\{user}", "Protocol": "tcp", "SourceIp": src,
                   "DestinationIp": dst, "DestinationPort": str(port)},
                  {"event_type": "network_connection", "user": user, "process": image, "source_ip": src},
                  stage, exec_pid=3100)

    # ---- output ----
    def render(self):
        """Returns (lines, truth, stages) with 1-based line numbers."""
        order = [SECURITY[0], SYSTEM[0], SYSMON[0]]
        rec = {}
        lines, truth, stages = [], {}, {}
        for chan_name in order:
            for e in sorted((e for e in self.events if e["obj"]["Channel"] == chan_name), key=lambda e: e["t"]):
                rec[chan_name] = rec.get(chan_name, 1000) + 1
                obj = {**e["obj"], "EventRecordID": rec[chan_name]}
                lines.append(json.dumps(obj, separators=(",", ":")))
                n = len(lines)
                truth[n] = e["truth"]
                if e["stage"]:
                    stages.setdefault(e["stage"], []).append(n)
        return lines, truth, stages


APPS = [
    ("C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe", "chrome.exe"),
    ("C:\\Program Files\\Microsoft Office\\root\\Office16\\OUTLOOK.EXE", "OUTLOOK.EXE"),
    ("C:\\Program Files\\Microsoft Office\\root\\Office16\\EXCEL.EXE", "EXCEL.EXE"),
    ("C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE", "WINWORD.EXE"),
    ("C:\\Users\\{u}\\AppData\\Local\\Microsoft\\Teams\\current\\Teams.exe", "Teams.exe"),
]
EXPLORER = "C:\\Windows\\explorer.exe"
DOMAINS = ["outlook.office365.com", "teams.microsoft.com", "www.google.com", "login.microsoftonline.com",
           "sharepoint.com", "update.googleapis.com"]


def normal_workday(log: WinLog, rnd, host: str, user: str, ip: str, day: datetime, *,
                   share_files: list[str] | None = None, overtime_chance: float = 0.12):
    """One ordinary day for one user: logon, apps, DNS, web, saved documents, share access, logoff."""
    from datetime import timedelta

    start = day.replace(hour=8, minute=0) + timedelta(minutes=rnd.randint(0, 90))
    end = day.replace(hour=17, minute=0) + timedelta(minutes=rnd.randint(0, 90))
    span = int((end - start).total_seconds())
    at = lambda: start + timedelta(seconds=rnd.randint(120, span - 60))  # noqa: E731

    log.logon(start, host, user)
    for _ in range(rnd.randint(4, 10)):
        image, name = rnd.choice(APPS)
        log.process(at(), host, user, image.format(u=user), f'"{image.format(u=user)}"', EXPLORER, rnd)
    for _ in range(rnd.randint(3, 8)):
        log.dns(at(), host, user, APPS[0][0], rnd.choice(DOMAINS))
    for _ in range(rnd.randint(2, 5)):
        log.network(at(), host, user, APPS[0][0], ip, f"52.96.{rnd.randint(0, 255)}.{rnd.randint(1, 254)}", 443)
    for i in range(rnd.randint(2, 10)):
        ext, app = rnd.choice([("docx", APPS[3][0]), ("xlsx", APPS[2][0]), ("pdf", APPS[0][0])])
        log.file_create(at(), host, user, app, f"C:\\Users\\{user}\\Documents\\work_{day:%m%d}_{i}.{ext}")
    if share_files:
        for _ in range(rnd.randint(0, 8)):
            log.file_access(at(), host, user, rnd.choice(share_files))
    log.logoff(end, host, user)

    if rnd.random() < overtime_chance:  # some people legitimately work late
        late = day.replace(hour=20, minute=0) + timedelta(minutes=rnd.randint(0, 60))
        log.logon(late, host, user)
        image, _ = rnd.choice(APPS[:3])
        log.process(late + timedelta(minutes=2), host, user, image, f'"{image}"', EXPLORER, rnd)
        log.logoff(late + timedelta(minutes=rnd.randint(15, 45)), host, user)
