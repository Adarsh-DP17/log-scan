"""Phase 5: PDF report, CSV exports, demo seeding."""
import csv
import hashlib
import io

import pytest

from app.reports.csv_export import safe
from app.synthetic import SCENARIOS


@pytest.fixture(scope="module")
def ransomware_case(client, investigator):
    s = SCENARIOS["ransomware"](7)
    cid = client.post("/cases", json={"name": "report test"}, headers=investigator).json()["case_id"]
    client.post(f"/cases/{cid}/evidence", files={"file": (s.filename, s.content.encode(), "application/json")},
                headers=investigator)
    client.post(f"/cases/{cid}/analysis", headers=investigator)
    return cid


def test_pdf_report(client, investigator, admin, ransomware_case):
    fs = client.get(f"/cases/{ransomware_case}/findings", headers=investigator).json()["items"]
    client.patch(f"/findings/{fs[0]['finding_id']}/review", json={"status": "confirmed", "note": "isolated host"},
                 headers=investigator)
    r = client.get(f"/cases/{ransomware_case}/report.pdf", headers=investigator)
    assert r.status_code == 200 and r.headers["content-type"] == "application/pdf"
    assert r.content.startswith(b"%PDF")
    digest = hashlib.sha256(r.content).hexdigest()
    assert r.headers["x-report-sha256"] == digest
    assert "attachment" in r.headers["content-disposition"]

    log = client.get("/audit", params={"action": "report_export"}, headers=admin).json()
    assert any(i["details"].get("sha256") == digest for i in log["items"])  # report hash recorded


def test_pdf_text_content(client, investigator, ransomware_case):
    pypdf = pytest.importorskip("pypdfium2")
    pdf = pypdf.PdfDocument(client.get(f"/cases/{ransomware_case}/report.pdf", headers=investigator).content)
    text = "\n".join(pdf[i].get_textpage().get_text_range() for i in range(len(pdf)))
    for expected in ("Investigation Report", "2. Evidence", "match", "3. Findings", "isolated host",
                     "4. Key event timeline", "6. Limitations", "vssadmin"):
        assert expected in text, expected


def test_csv_exports(client, analyst, ransomware_case):
    r = client.get(f"/cases/{ransomware_case}/export/events.csv", headers=analyst)
    assert r.status_code == 200
    rows = list(csv.DictReader(io.StringIO(r.content.decode("utf-8-sig"))))
    assert len(rows) == len(SCENARIOS["ransomware"](7).lines)
    assert rows[0]["evidence_file"].endswith(".jsonl") and rows[0]["raw_record_reference"].startswith("line:")
    times = [x["timestamp_utc"] for x in rows]
    assert times == sorted(times)

    f = client.get(f"/cases/{ransomware_case}/export/findings.csv", headers=analyst)
    frows = list(csv.DictReader(io.StringIO(f.content.decode("utf-8-sig"))))
    assert {"suspicious_process_execution", "file_activity_burst"} <= {x["detector"] for x in frows}
    assert all(x["source_records"] for x in frows)  # every finding points at source lines


def test_exports_need_login_and_a_run(client, investigator):
    assert client.get("/cases/x/report.pdf").status_code == 401
    cid = client.post("/cases", json={"name": "no run"}, headers=investigator).json()["case_id"]
    assert client.get(f"/cases/{cid}/export/findings.csv", headers=investigator).status_code == 404
    assert client.get(f"/cases/{cid}/report.pdf", headers=investigator).status_code == 200  # still a valid report


@pytest.mark.parametrize("value,expected", [
    ("=HYPERLINK(\"http://x\")", "'=HYPERLINK(\"http://x\")"), ("+1", "'+1"), ("@SUM(A1)", "'@SUM(A1)"),
    ("-cmd", "'-cmd"), ("normal", "normal"), (None, ""), (42, "42"),
])
def test_csv_formula_injection_is_neutralised(value, expected):
    assert safe(value) == expected


def test_seed_demo(client):
    from app.cli import main
    assert main(["seed-demo", "--owner", "nobody"]) == 1
    assert main(["seed-demo", "--owner", "admin"]) == 0
    tok = client.post("/auth/token", data={"username": "admin", "password": "correct-horse-battery"}).json()
    names = [c["name"] for c in client.get("/cases", headers={"Authorization": f"Bearer {tok['access_token']}"}).json()]
    assert sum(n.startswith("[Demo]") for n in names) == 3
