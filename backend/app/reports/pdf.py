"""Renders the investigation report as PDF with ReportLab (PRD FR-10, section 18).

Structure: summary -> evidence (with a fresh integrity check) -> findings (automated output
and investigator review shown separately) -> key event timeline -> method -> limitations.
"""
from io import BytesIO
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (KeepTogether, PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table,
                                TableStyle)

APP_VERSION = "0.5.0"
SEV_COLORS = {"critical": "#d63c3c", "high": "#ec6a2e", "medium": "#c08a00", "low": "#4c8bf5", "info": "#8a94a6"}
INK, MUTED, LINE = colors.HexColor("#1f2430"), colors.HexColor("#6b7280"), colors.HexColor("#d9dde6")

_ss = getSampleStyleSheet()
S = {
    "title": ParagraphStyle("t", parent=_ss["Title"], fontSize=20, leading=24, alignment=TA_LEFT, textColor=INK,
                            spaceAfter=4),
    "h1": ParagraphStyle("h1", parent=_ss["Heading1"], fontSize=14, leading=18, textColor=INK, spaceBefore=10,
                         spaceAfter=6),
    "h2": ParagraphStyle("h2", parent=_ss["Heading2"], fontSize=11, leading=14, textColor=INK, spaceBefore=8,
                         spaceAfter=3),
    "body": ParagraphStyle("b", parent=_ss["BodyText"], fontSize=9, leading=12, textColor=INK),
    "small": ParagraphStyle("s", parent=_ss["BodyText"], fontSize=7.5, leading=9.5, textColor=INK),
    "muted": ParagraphStyle("m", parent=_ss["BodyText"], fontSize=8, leading=10, textColor=MUTED),
    "mono": ParagraphStyle("mono", parent=_ss["BodyText"], fontName="Courier", fontSize=7, leading=9, textColor=INK),
    "warn": ParagraphStyle("w", parent=_ss["BodyText"], fontSize=8, leading=10.5, textColor=colors.HexColor("#7a5a00"),
                           backColor=colors.HexColor("#fff8e6"), borderPadding=4, spaceBefore=3, spaceAfter=3),
    "review": ParagraphStyle("r", parent=_ss["BodyText"], fontSize=8.5, leading=11, textColor=INK,
                             backColor=colors.HexColor("#f0faf3"), borderPadding=4, spaceBefore=3, spaceAfter=3),
}


def P(text, style="body"):
    return Paragraph(escape(str(text)) if not isinstance(text, Paragraph) else text, S[style])


def t(dt, seconds=True):
    if not dt:
        return "—"
    return dt.strftime("%Y-%m-%d %H:%M:%S" if seconds else "%Y-%m-%d %H:%M") + " UTC"


def sev(s):
    return Paragraph(f'<font color="{SEV_COLORS.get(s, "#8a94a6")}"><b>{escape(s.upper())}</b></font>', S["small"])


def grid(rows, widths, header=True, font=7.5):
    tbl = Table(rows, colWidths=widths, repeatRows=1 if header else 0)
    style = [
        ("FONTSIZE", (0, 0), (-1, -1), font),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LINEBELOW", (0, 0), (-1, -1), 0.25, LINE),
        ("TOPPADDING", (0, 0), (-1, -1), 3),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
        ("LEFTPADDING", (0, 0), (-1, -1), 3),
    ]
    if header:
        style += [("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#f1f3f8")),
                  ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"), ("TEXTCOLOR", (0, 0), (-1, 0), MUTED)]
    tbl.setStyle(TableStyle(style))
    return tbl


def cell(text, style="small", limit=None):
    text = "" if text is None else str(text)
    if limit and len(text) > limit:
        text = text[: limit - 1] + "…"
    return Paragraph(escape(text), S[style])


def _footer(data):
    def draw(canvas, doc):
        canvas.saveState()
        canvas.setFont("Helvetica", 7)
        canvas.setFillColor(MUTED)
        canvas.drawString(15 * mm, 10 * mm, f"Log Scan v{APP_VERSION} · Case: {data['case']['name'][:60]} · "
                                            f"generated {t(data['generated_at'], False)} by {data['generated_by']}")
        canvas.drawRightString(A4[0] - 15 * mm, 10 * mm, f"Page {doc.page}")
        canvas.drawString(15 * mm, A4[1] - 10 * mm, "Automated findings are hypotheses for review, not conclusions.")
        canvas.restoreState()
    return draw


def _detail_rows(x: dict) -> list[list]:
    skip = {"rule", "logic", "limitation", "method", "correlation_id", "sequence", "links", "confidence_rule",
            "top_features", "features", "window", "ignored_shared_ips", "data"}
    rows = []
    for k, v in x.items():
        if k in skip or v in (None, "", [], {}):
            continue
        if isinstance(v, list):
            v = ", ".join(map(str, v))
        elif isinstance(v, dict):
            v = ", ".join(f"{a}={b}" for a, b in v.items())
        rows.append([cell(k.replace("_", " "), "muted"), cell(v, limit=300)])
    return rows


def _finding(f: dict, n: int) -> list:
    x = f["explanation"]
    meta = f"{f['kind']} · {f['detector']} v{f['detector_version']}"
    if f["confidence"]:
        meta += f" · confidence {f['confidence']}"
    if f["kind"] == "anomaly" and f["score"] is not None:
        meta += f" · score {f['score']:.2f}"
    block = [
        Table([[sev(f["severity"]), Paragraph(f"<b>{n}. {escape(f['title'])}</b>", S["body"])]],
              colWidths=[20 * mm, 160 * mm], style=[("VALIGN", (0, 0), (-1, -1), "TOP"),
                                                    ("LEFTPADDING", (0, 0), (-1, -1), 0)]),
        P(f"{meta} · {t(f['first_seen'])} -> {t(f['last_seen'])} · {f['event_count']} linked events", "muted"),
    ]
    ents = "; ".join(f"{k}: {', '.join(v[:6])}" for k, v in f["entities"].items() if v)
    if ents:
        block.append(P(ents, "muted"))
    block.append(Spacer(1, 3))
    block.append(Paragraph("<b>Why it was flagged (automated):</b> " + escape(x.get("logic") or x.get("method") or ""),
                           S["body"]))
    if f["kind"] == "anomaly" and x.get("top_features"):
        feats = "; ".join(f"{a['feature'].replace('_', ' ')} = {a['value']:g} (typical {a['typical']:g}, z {a['z']})"
                          for a in x["top_features"])
        block.append(P(f"Most unusual features: {feats}", "small"))
    if f["kind"] == "correlation" and x.get("sequence"):
        steps = " -> ".join(s["detector"] for s in x["sequence"])
        kinds = {}
        for link in x.get("links", []):
            kinds[link["type"]] = kinds.get(link["type"], 0) + 1
        block.append(P(f"Sequence: {steps}", "small"))
        block.append(P("Links: " + ", ".join(f"{v} {k}" for k, v in kinds.items()), "small"))
    rows = _detail_rows(x)
    if rows:
        block.append(grid(rows, [35 * mm, 145 * mm], header=False, font=7))
    if x.get("limitation"):
        block.append(P(f"Limitation: {x['limitation']}", "warn"))

    review = f"<b>Investigator review:</b> {escape(f['review_status'])}"
    if f["reviewed_by"]:
        review += f" by {escape(f['reviewed_by'])} on {t(f['reviewed_at'], False)}"
    if f["review_note"]:
        review += f' - "{escape(f["review_note"])}"'
    if f["review_status"] == "open":
        review += " (not yet reviewed)"
    block.append(Paragraph(review, S["review"]))

    if f["events"]:
        ev_rows = [["Role", "Time (UTC)", "Type", "User", "Source record"]]
        for e in f["events"]:
            ev_rows.append([cell(e["role"]), cell(t(e["time"]).replace(" UTC", "")), cell(e["type"]),
                            cell(e["user"] or "—", limit=24), cell(f"{e['file']} {e['ref']}", "mono", limit=60)])
        block.append(grid(ev_rows, [16 * mm, 32 * mm, 32 * mm, 30 * mm, 70 * mm]))
        if f["event_count"] > len(f["events"]):
            block.append(P(f"... {f['event_count'] - len(f['events'])} more events linked; see the CSV export "
                           "or the dashboard.", "muted"))
    block.append(Spacer(1, 8))
    return [KeepTogether(block[:6]), *block[6:]]


def render_pdf(data: dict) -> bytes:
    buf = BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=15 * mm, rightMargin=15 * mm, topMargin=16 * mm,
                            bottomMargin=16 * mm, title=f"Log Scan report - {data['case']['name']}",
                            author=data["generated_by"], subject="Investigation report")
    c, ev, run = data["case"], data["events"], data["run"]
    story = [
        P("Investigation Report", "title"),
        P(c["name"], "h2"),
    ]
    if c["description"]:
        story.append(P(c["description"], "muted"))
    story += [Spacer(1, 6), grid([
        [cell("Case ID", "muted"), cell(c["id"], "mono")],
        [cell("Case created", "muted"), cell(f"{t(c['created_at'], False)} by {c['created_by']}")],
        [cell("Report generated", "muted"), cell(f"{t(data['generated_at'])} by {data['generated_by']}")],
        [cell("Analysis run", "muted"),
         cell(f"{run['id']} · {t(run['started_at'], False)} · engine v{run['engine_version']}" if run
              else "No completed analysis run")],
    ], [35 * mm, 145 * mm], header=False)]

    # 1. Summary
    story.append(P("1. Summary", "h1"))
    bs, br = data["by_severity"], data["by_review"]
    story.append(grid([
        ["Events", "Time range (UTC)", "Evidence files", "Findings (crit / high / med / low)", "Review (open / conf / dism)"],
        [f"{ev['total']:,}", cell(f"{t(ev['first'], False)} -> {t(ev['last'], False)}"), str(len(data["evidence"])),
         f"{bs.get('critical', 0)} / {bs.get('high', 0)} / {bs.get('medium', 0)} / {bs.get('low', 0)}",
         f"{br.get('open', 0)} / {br.get('confirmed', 0)} / {br.get('dismissed', 0)}"],
    ], [22 * mm, 55 * mm, 22 * mm, 45 * mm, 36 * mm]))
    confirmed = [f for f in data["findings"] if f["review_status"] == "confirmed"]
    story.append(Spacer(1, 4))
    if confirmed:
        story.append(P(f"Investigators confirmed {len(confirmed)} finding(s): " +
                       "; ".join(f["title"] for f in confirmed[:6]) + ("…" if len(confirmed) > 6 else "") + "."))
    elif run:
        story.append(P("No finding has been confirmed by an investigator yet. Everything below is automated "
                       "output awaiting review."))

    # 2. Evidence
    story.append(P("2. Evidence", "h1"))
    story.append(P("Each original file is stored read-only. Its SHA-256 was recorded at upload and recomputed "
                   "when this report was generated.", "muted"))
    rows = [["File", "Type", "Uploaded (UTC)", "Events", "Integrity now"]]
    for e in data["evidence"]:
        status = {"match": "<font color='#2f9e44'><b>match</b></font>",
                  "MISMATCH": "<font color='#d63c3c'><b>MISMATCH</b></font>"}.get(e["integrity"], e["integrity"])
        rows.append([Paragraph(f"<b>{escape(e['filename'])}</b><br/><font face='Courier' size='6.5'>"
                               f"sha256 {e['sha256']}</font>", S["small"]),
                     cell(f"{e['log_type']} · {e['size_bytes']:,} B"),
                     cell(f"{t(e['uploaded_at'], False)} by {e['uploaded_by']}"),
                     cell(f"{e['events']:,}" + (f" ({e['parse_errors']} unparsed)" if e["parse_errors"] else "")),
                     Paragraph(status, S["small"])])
    story.append(grid(rows, [78 * mm, 28 * mm, 36 * mm, 20 * mm, 18 * mm]) if data["evidence"]
                 else P("No evidence uploaded.", "muted"))

    # 3. Findings
    story.append(PageBreak())
    story.append(P("3. Findings", "h1"))
    story.append(P("Ordered: confirmed first, then open, by severity. Each finding shows the automated explanation, "
                   "then, separately, the investigator's review. " +
                   ("Dismissed findings are included." if data["include_dismissed"]
                    else "Dismissed findings are omitted."), "muted"))
    if not data["findings"]:
        story.append(P("No findings." if run else "Analysis has not been run for this case.", "body"))
    for i, f in enumerate(data["findings"], start=1):
        story += _finding(f, i)

    # 4. Key timeline
    story.append(P("4. Key event timeline", "h1"))
    story.append(P("Source events behind high and critical findings (not dismissed), in time order. "
                   "This is a tentative sequence, not proof of causation.", "muted"))
    if data["timeline"]:
        rows = [["Time (UTC)", "Host", "User", "Event", "Detail", "Source record"]]
        for e in data["timeline"]:
            rows.append([cell(t(e["time"]).replace(" UTC", "")), cell(e["host"], limit=18), cell(e["user"] or "—", limit=16),
                         cell(e["type"]), cell(e["message"], limit=90), cell(e["ref"], "mono")])
        story.append(grid(rows, [30 * mm, 22 * mm, 20 * mm, 28 * mm, 60 * mm, 20 * mm]))
    else:
        story.append(P("No high or critical findings.", "body"))

    # 5. Method
    story.append(P("5. Method and parameters", "h1"))
    if run:
        story.append(P(f"Engine v{run['engine_version']}: rule-based detections, Isolation Forest anomaly scoring over "
                       "(host, user, hour) windows, and correlation of findings by shared identifiers (user, source "
                       "IP) or host proximity. Thresholds used for this run:", "body"))
        params = list(run["params"].items())
        half = (len(params) + 1) // 2
        rows = []
        for i in range(half):
            a = params[i]
            b = params[i + half] if i + half < len(params) else ("", "")
            rows.append([cell(a[0].replace("_", " "), "muted"), cell(a[1]), cell(b[0].replace("_", " "), "muted"), cell(b[1])])
        story.append(grid(rows, [55 * mm, 35 * mm, 55 * mm, 35 * mm], header=False))
        an = (run["summary"] or {}).get("anomaly", {})
        story.append(P(f"Anomaly detection: {an.get('status', 'n/a')}"
                       + (f" ({an.get('windows')} windows)" if an.get("windows") else "")
                       + (f" - {an['reason']}" if an.get("reason") else ""), "muted"))

    # 6. Limitations
    story.append(P("6. Limitations", "h1"))
    lim = [
        "Log Scan assists investigation; it does not replace investigative judgment. Automated scores and "
        "correlations are not proof of intent, identity or causation (PRD 18).",
        "The analysis only covers the evidence listed in section 2. Events that were never logged, or logs not "
        "supplied, cannot be reconstructed.",
        "A matching hash shows the stored file is unchanged since upload; it does not prove the file was "
        "collected correctly or is authentic.",
    ]
    if ev["inferred_timestamps"]:
        lim.append(f"{ev['inferred_timestamps']:,} events have inferred timestamps (e.g. syslog lines without a year "
                   "or timezone). Their exact times and order relative to other sources may be off.")
    errors = sum(e["parse_errors"] for e in data["evidence"])
    if errors:
        lim.append(f"{errors:,} source lines could not be parsed and are not included in the analysis.")
    if data["by_review"].get("open"):
        lim.append(f"{data['by_review']['open']} finding(s) have not been reviewed by an investigator.")
    bad = [e["filename"] for e in data["evidence"] if e["integrity"] != "match"]
    if bad:
        lim.append("INTEGRITY WARNING: the following files no longer match their recorded hash: " + ", ".join(bad))
    for item in lim:
        story.append(P(f"- {item}", "body"))

    doc.build(story, onFirstPage=_footer(data), onLaterPages=_footer(data))
    return buf.getvalue()
