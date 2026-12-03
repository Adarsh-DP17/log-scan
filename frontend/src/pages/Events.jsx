import { useState } from "react";
import { useOutletContext, useSearchParams } from "react-router-dom";
import EventDetail from "../components/EventDetail";
import { Card, Drawer, Empty, ErrorBox, Pager, SeverityBadge, Spinner } from "../components/ui";
import { fmtTime } from "../format";
import { useApi } from "../useApi";

// Filters live in the URL (?ip=...&event_type=...), so a filtered view can be shared or bookmarked.
const FIELDS = ["start", "end", "event_type", "severity", "host", "user", "ip", "process", "file_path", "q"];
const LIMIT = 50;

// <input type="datetime-local"> has no timezone; we treat what is typed as UTC.
const toInput = (iso) => (iso ? iso.slice(0, 16) : "");
const fromInput = (v) => (v ? `${v}:00Z` : "");

export default function Events() {
  const { caseId } = useOutletContext();
  const [params, setParams] = useSearchParams();
  const filters = Object.fromEntries(FIELDS.map((f) => [f, params.get(f) || ""]));
  const offset = Number(params.get("offset") || 0);
  const [draft, setDraft] = useState(filters);
  const [openEvent, setOpenEvent] = useState(null);

  const facets = useApi(`/cases/${caseId}/events/facets`);
  const { data, error, loading } = useApi(`/cases/${caseId}/events`, { ...filters, limit: LIMIT, offset });

  const apply = (next, newOffset = 0) => {
    const p = {};
    Object.entries(next).forEach(([k, v]) => v && (p[k] = v));
    if (newOffset) p.offset = String(newOffset);
    setParams(p);
  };
  const set = (k) => (e) => setDraft({ ...draft, [k]: e.target.value });
  const active = Object.entries(filters).filter(([, v]) => v);

  return (
    <div className="stack">
      <Card>
        <form className="filters" onSubmit={(e) => { e.preventDefault(); apply(draft); }}>
          <label>From (UTC)<input type="datetime-local" value={toInput(draft.start)}
                                  onChange={(e) => setDraft({ ...draft, start: fromInput(e.target.value) })} /></label>
          <label>To (UTC)<input type="datetime-local" value={toInput(draft.end)}
                                onChange={(e) => setDraft({ ...draft, end: fromInput(e.target.value) })} /></label>
          <Facet label="Event type" value={draft.event_type} onChange={set("event_type")} options={facets.data?.event_type} />
          <Facet label="Severity" value={draft.severity} onChange={set("severity")} options={facets.data?.severity} />
          <Facet label="Host" value={draft.host} onChange={set("host")} options={facets.data?.host} />
          <Facet label="User" value={draft.user} onChange={set("user")} options={facets.data?.user} />
          <label>IP<input value={draft.ip} onChange={set("ip")} placeholder="source or destination" /></label>
          <label>Process<input value={draft.process} onChange={set("process")} placeholder="contains…" /></label>
          <label>File path<input value={draft.file_path} onChange={set("file_path")} placeholder="contains…" /></label>
          <label className="wide">Message text<input value={draft.q} onChange={set("q")} placeholder="e.g. Failed password" /></label>
          <div className="filter-actions">
            <button className="primary">Search</button>
            <button type="button" className="ghost" onClick={() => { const empty = Object.fromEntries(FIELDS.map((f) => [f, ""])); setDraft(empty); apply(empty); }}>
              Clear
            </button>
          </div>
        </form>
        {active.length > 0 && (
          <div className="chips">
            {active.map(([k, v]) => (
              <button key={k} className="chip" onClick={() => { const n = { ...filters, [k]: "" }; setDraft(n); apply(n); }}>
                {k}: {k === "start" || k === "end" ? fmtTime(v, { seconds: false }) : v} ✕
              </button>
            ))}
          </div>
        )}
      </Card>

      <Card title={data ? `${data.total.toLocaleString("en-US")} events` : "Events"}
            actions={data && <Pager total={data.total} limit={LIMIT} offset={offset} onChange={(o) => apply(filters, o)} />}>
        {loading && <Spinner />}
        <ErrorBox error={error} />
        {data && !data.total && <Empty>No events match these filters.</Empty>}
        {data?.items.length > 0 && (
          <table className="table compact">
            <thead>
              <tr><th>Time (UTC)</th><th>Type</th><th>Sev.</th><th>Host</th><th>User</th><th>Source IP</th><th>Process</th><th>Message</th></tr>
            </thead>
            <tbody>
              {data.items.map((e) => (
                <tr key={e.event_id} className="clickable" onClick={() => setOpenEvent(e.event_id)}>
                  <td className="nowrap">
                    {fmtTime(e.timestamp_utc)}
                    {e.timestamp_confidence !== "exact" && <span className="muted" title={`timestamp ${e.timestamp_confidence}`}> ~</span>}
                  </td>
                  <td><code>{e.event_type}</code></td>
                  <td><SeverityBadge value={e.severity} /></td>
                  <td>{e.host || "—"}</td>
                  <td>{e.user || "—"}</td>
                  <td>{e.source_ip || "—"}</td>
                  <td className="truncate" title={e.process || ""}>{e.process || "—"}</td>
                  <td className="truncate" title={e.message || ""}>{e.message}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        {data?.items.length > 0 && <p className="muted small">~ = timestamp inferred (no year or timezone in the original record).</p>}
      </Card>

      <Drawer open={Boolean(openEvent)} onClose={() => setOpenEvent(null)} title="Event detail">
        <EventDetail eventId={openEvent} />
      </Drawer>
    </div>
  );
}

function Facet({ label, value, onChange, options }) {
  return (
    <label>
      {label}
      <select value={value} onChange={onChange}>
        <option value="">Any</option>
        {value && !options?.some((o) => o.value === value) && <option value={value}>{value}</option>}
        {(options || []).map((o) => (
          <option key={o.value} value={o.value}>{o.value} ({o.count})</option>
        ))}
      </select>
    </label>
  );
}
