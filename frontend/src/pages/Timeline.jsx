import { useMemo, useState } from "react";
import { useNavigate, useOutletContext } from "react-router-dom";
import EventDetail from "../components/EventDetail";
import Plot from "../components/Plot";
import { Card, Drawer, Empty, ErrorBox, Spinner } from "../components/ui";
import { SEVERITY_COLORS, fmtTime, parseUtc, plotTime } from "../format";
import { useApi } from "../useApi";

// Chronological view (PRD FR-09): one row per event type, one dot per event,
// with the latest run's findings drawn as shaded bands across the top row.
const FINDINGS_ROW = "▲ findings";

export default function Timeline() {
  const { caseId } = useOutletContext();
  const navigate = useNavigate();
  const [filters, setFilters] = useState({ event_type: "", host: "", user: "", min_finding_severity: "medium" });
  const [range, setRange] = useState({ start: "", end: "" });
  const [openEvent, setOpenEvent] = useState(null);
  const facets = useApi(`/cases/${caseId}/events/facets`);
  const { data, error, loading } = useApi(`/cases/${caseId}/timeline`, { ...filters, ...range, limit: 5000 });

  // Evidence from different years squeezes everything into a dot; jump to where the findings are.
  const zoomToFindings = () => {
    const fs = data?.findings || [];
    if (!fs.length) return;
    const pad = 15 * 60 * 1000;
    const start = Math.min(...fs.map((f) => parseUtc(f.first_seen).getTime())) - pad;
    const end = Math.max(...fs.map((f) => parseUtc(f.last_seen).getTime())) + pad;
    setRange({ start: new Date(start).toISOString(), end: new Date(end).toISOString() });
  };

  const { traces, shapes, rows } = useMemo(() => build(data), [data]);
  const set = (k) => (e) => setFilters({ ...filters, [k]: e.target.value });

  return (
    <div className="stack">
      <Card>
        <div className="filters">
          {["event_type", "host", "user"].map((k) => (
            <label key={k}>{k.replace("_", " ")}
              <select value={filters[k]} onChange={set(k)}>
                <option value="">Any</option>
                {(facets.data?.[k] || []).map((o) => <option key={o.value} value={o.value}>{o.value} ({o.count})</option>)}
              </select>
            </label>
          ))}
          <label>From (UTC)
            <input type="datetime-local" value={range.start.slice(0, 16)}
                   onChange={(e) => setRange({ ...range, start: e.target.value ? `${e.target.value}:00Z` : "" })} />
          </label>
          <label>To (UTC)
            <input type="datetime-local" value={range.end.slice(0, 16)}
                   onChange={(e) => setRange({ ...range, end: e.target.value ? `${e.target.value}:00Z` : "" })} />
          </label>
          <label>Show findings
            <select value={filters.min_finding_severity} onChange={set("min_finding_severity")}>
              <option value="low">low and above</option>
              <option value="medium">medium and above</option>
              <option value="high">high and above</option>
              <option value="critical">critical only</option>
            </select>
          </label>
          <div className="filter-actions">
            <button className="ghost" onClick={zoomToFindings} disabled={!data?.findings?.length}>Zoom to findings</button>
            {(range.start || range.end) && (
              <button className="ghost" onClick={() => setRange({ start: "", end: "" })}>All time</button>
            )}
          </div>
        </div>
      </Card>

      <Card title={data ? `${data.returned.toLocaleString("en-US")} events${data.truncated ? ` (first ${data.returned} of ${data.total})` : ""}` : "Timeline"}
            actions={(range.start || range.end) && <span className="muted small">{fmtTime(range.start, { seconds: false })} → {fmtTime(range.end, { seconds: false })}</span>}>
        {loading && <Spinner />}
        <ErrorBox error={error} />
        {data && !data.returned && <Empty>No events with timestamps match these filters.</Empty>}
        {data?.returned > 0 && (
          <>
            <Plot
              height={Math.max(320, rows.length * 34 + 90)}
              data={traces}
              layout={{
                margin: { l: 170, r: 20, t: 10, b: 50 },
                xaxis: { type: "date", title: { text: "UTC" } },
                yaxis: { type: "category", categoryorder: "array", categoryarray: rows, automargin: true },
                shapes,
                hovermode: "closest",
                dragmode: "zoom",
              }}
              onClick={(e) => {
                const p = e.points?.[0];
                if (!p?.customdata) return;
                if (p.customdata.kind === "finding") navigate(`/cases/${caseId}/findings?f=${p.customdata.id}`);
                else setOpenEvent(p.customdata.id);
              }}
            />
            <div className="legend">
              {["critical", "high", "medium", "low", "info"].map((s) => (
                <span key={s}><i style={{ background: SEVERITY_COLORS[s] }} />{s}</span>
              ))}
              <span className="muted">· Drag to zoom, double-click to reset. Click a dot for the event, a ▲ for the finding.</span>
            </div>
          </>
        )}
        {data?.truncated && (
          <p className="muted small">Too many events to draw at once. Filter or pick a narrower time range to see the rest.</p>
        )}
      </Card>

      <Drawer open={Boolean(openEvent)} onClose={() => setOpenEvent(null)} title="Event detail">
        <EventDetail eventId={openEvent} />
      </Drawer>
    </div>
  );
}

function build(data) {
  if (!data?.events?.length) return { traces: [], shapes: [], rows: [] };
  const color = (sev) => SEVERITY_COLORS[sev] || SEVERITY_COLORS.info;
  const order = ["info", "verbose", "notice", "low", "warning", "medium", "error", "high", "critical"];
  const rank = (s) => Math.max(0, order.indexOf(s || "info"));

  const types = [...new Set(data.events.map((e) => e.event_type))].sort();
  const rows = [...types].reverse();
  const evTrace = {
    type: "scattergl",
    mode: "markers",
    x: data.events.map((e) => plotTime(e.t)),
    y: data.events.map((e) => e.event_type),
    marker: {
      size: data.events.map((e) => 6 + rank(e.severity)),
      color: data.events.map((e) => color(e.severity)),
      opacity: 0.8,
      line: { width: 0 },
    },
    customdata: data.events.map((e) => ({ kind: "event", id: e.event_id })),
    text: data.events.map((e) =>
      `<b>${e.event_type}</b> · ${e.severity || "info"}<br>${e.t.slice(0, 19).replace("T", " ")} UTC<br>` +
      `${e.user ? `user ${e.user} · ` : ""}${e.host || ""}${e.source_ip ? ` · ${e.source_ip}` : ""}<br>` +
      `${escapeHtml(e.message).slice(0, 120)}`),
    hovertemplate: "%{text}<extra></extra>",
  };

  const findings = data.findings || [];
  const fTrace = {
    type: "scatter",
    mode: "markers",
    x: findings.map((f) => plotTime(f.first_seen)),
    y: findings.map(() => FINDINGS_ROW),
    marker: { symbol: "triangle-up", size: 13, color: findings.map((f) => color(f.severity)),
              line: { width: 1, color: "#fff" } },
    customdata: findings.map((f) => ({ kind: "finding", id: f.finding_id })),
    text: findings.map((f) => `<b>${escapeHtml(f.title)}</b><br>${f.severity} · ${f.kind} · ${f.review_status}`),
    hovertemplate: "%{text}<extra></extra>",
  };
  const shapes = findings
    .filter((f) => f.last_seen !== f.first_seen)
    .map((f) => ({
      type: "rect", xref: "x", yref: "paper", x0: plotTime(f.first_seen), x1: plotTime(f.last_seen), y0: 0, y1: 1,
      fillcolor: color(f.severity), opacity: 0.08, line: { width: 0 }, layer: "below",
    }));

  return { traces: findings.length ? [evTrace, fTrace] : [evTrace], shapes, rows: findings.length ? [...rows, FINDINGS_ROW] : rows };
}

function escapeHtml(s) {
  return String(s || "").replace(/[&<>]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;" })[c]);
}
