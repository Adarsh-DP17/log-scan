import { useState } from "react";
import { useOutletContext, useSearchParams } from "react-router-dom";
import EventDetail from "../components/EventDetail";
import FindingDetail from "../components/FindingDetail";
import { Card, Drawer, Empty, ErrorBox, Pager, SeverityBadge, Spinner, Status } from "../components/ui";
import { fmtTime } from "../format";
import { useApi } from "../useApi";

// The open finding is in the URL (?f=<id>), so other screens (timeline, overview) can link to it.
const LIMIT = 50;

export default function Findings() {
  const { caseId } = useOutletContext();
  const [params, setParams] = useSearchParams();
  const get = (k) => params.get(k) || "";
  const filters = {
    run_id: get("run_id"), kind: get("kind"), severity: get("severity"), min_severity: get("min_severity"),
    review_status: get("review_status"), detector: get("detector"),
  };
  const offset = Number(get("offset") || 0);
  const openFinding = get("f");
  const [openEvent, setOpenEvent] = useState(null);

  const runs = useApi(`/cases/${caseId}/analysis`);
  const page = useApi(`/cases/${caseId}/findings`, { ...filters, limit: LIMIT, offset });

  const update = (changes) => {
    const next = Object.fromEntries(params.entries());
    Object.entries(changes).forEach(([k, v]) => (v ? (next[k] = v) : delete next[k]));
    if (!("offset" in changes) && !("f" in changes)) delete next.offset;
    setParams(next);
  };
  const sel = (k) => (e) => update({ [k]: e.target.value });
  const completed = (runs.data || []).filter((r) => r.status === "completed");

  return (
    <div className="stack">
      <Card>
        <div className="filters">
          <label>Analysis run
            <select value={filters.run_id} onChange={sel("run_id")}>
              <option value="">Latest completed</option>
              {completed.map((r) => (
                <option key={r.run_id} value={r.run_id}>{fmtTime(r.started_at)} · {r.summary?.findings ?? 0} findings</option>
              ))}
            </select>
          </label>
          <label>Kind
            <select value={filters.kind} onChange={sel("kind")}>
              <option value="">All</option><option value="rule">Rule</option>
              <option value="anomaly">Anomaly</option><option value="correlation">Correlation</option>
            </select>
          </label>
          <label>Severity
            <select value={filters.severity ? `=${filters.severity}` : filters.min_severity ? `>=${filters.min_severity}` : ""}
                    onChange={(e) => {
                      const v = e.target.value;
                      update({ severity: v.startsWith("=") ? v.slice(1) : "", min_severity: v.startsWith(">=") ? v.slice(2) : "" });
                    }}>
              <option value="">All</option>
              <option value=">=medium">Medium and above</option>
              <option value=">=high">High and above</option>
              {["critical", "high", "medium", "low", "info"].map((s) => <option key={s} value={`=${s}`}>Only {s}</option>)}
            </select>
          </label>
          <label>Review
            <select value={filters.review_status} onChange={sel("review_status")}>
              <option value="">All</option><option value="open">Open</option>
              <option value="confirmed">Confirmed</option><option value="dismissed">Dismissed</option>
            </select>
          </label>
          {filters.detector && (
            <div className="filter-actions"><button className="chip" onClick={() => update({ detector: "" })}>detector: {filters.detector} ✕</button></div>
          )}
        </div>
      </Card>

      <Card title={page.data ? `${page.data.total} findings` : "Findings"}
            actions={page.data && <Pager total={page.data.total} limit={LIMIT} offset={offset} onChange={(o) => update({ offset: String(o) })} />}>
        {page.loading && <Spinner />}
        <ErrorBox error={page.error} />
        {page.data && !page.data.run_id && <Empty>No completed analysis yet. Run it from the Overview tab.</Empty>}
        {page.data?.run_id && !page.data.total && <Empty>No findings match these filters.</Empty>}
        {page.data?.items.length > 0 && (
          <table className="table">
            <thead>
              <tr><th>Severity</th><th>Finding</th><th>Kind</th><th>First seen (UTC)</th><th>Events</th><th>Review</th></tr>
            </thead>
            <tbody>
              {page.data.items.map((f) => (
                <tr key={f.finding_id} className={`clickable ${f.review_status === "dismissed" ? "dimmed" : ""}`}
                    onClick={() => update({ f: f.finding_id })}>
                  <td><SeverityBadge value={f.severity} /></td>
                  <td>
                    <div className="strong">{f.title}</div>
                    <div className="muted small"><code>{f.detector}</code>
                      {f.confidence && ` · confidence ${f.confidence}`}
                      {f.kind === "anomaly" && f.score !== null && ` · score ${f.score.toFixed(2)}`}</div>
                  </td>
                  <td><span className="pill">{f.kind}</span></td>
                  <td className="nowrap">{fmtTime(f.first_seen)}</td>
                  <td>{f.event_count}</td>
                  <td><Status value={f.review_status} /></td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Card>

      <Drawer open={Boolean(openFinding)} onClose={() => update({ f: "" })} title="Finding">
        {openFinding && (
          <FindingDetail
            key={openFinding}
            findingId={openFinding}
            onOpenEvent={setOpenEvent}
            onOpenFinding={(id) => update({ f: id })}
            onReviewed={page.reload}
          />
        )}
      </Drawer>
      <Drawer open={Boolean(openEvent)} onClose={() => setOpenEvent(null)} title="Event detail" level={1}>
        <EventDetail eventId={openEvent} />
      </Drawer>
    </div>
  );
}
