import { useEffect, useRef, useState } from "react";
import { Link, useNavigate, useOutletContext } from "react-router-dom";
import { api } from "../api";
import { useAuth } from "../auth";
import Plot from "../components/Plot";
import { Card, Drawer, Empty, ErrorBox, Spinner, Stat, Status } from "../components/ui";
import { SEVERITIES, SEVERITY_COLORS, fmtBytes, fmtNumber, fmtTime, plotTime, short } from "../format";
import { useApi } from "../useApi";

const busy = (s) => s === "pending" || s === "processing" || s === "running";

export default function Overview() {
  const { caseId } = useOutletContext();
  const navigate = useNavigate();
  const summary = useApi(`/cases/${caseId}/summary`);
  const s = summary.data;

  return (
    <div className="stack">
      {summary.loading && <Spinner />}
      <ErrorBox error={summary.error} />
      {s && (
        <>
          <div className="stats">
            <Stat label="Events" value={fmtNumber(s.events)}
                  sub={s.first_event ? `${fmtTime(s.first_event, { seconds: false })} → ${fmtTime(s.last_event, { seconds: false })}` : "no events yet"} />
            <Stat label="Evidence files" value={fmtNumber(Object.values(s.evidence_by_status).reduce((a, b) => a + b, 0))}
                  sub={Object.entries(s.evidence_by_status).map(([k, v]) => `${v} ${k}`).join(" · ") || "none uploaded"} />
            <Stat label="Critical / high findings" tone={(s.findings?.by_severity?.critical || 0) ? "alert" : ""}
                  value={s.findings ? `${s.findings.by_severity.critical || 0} / ${s.findings.by_severity.high || 0}` : "—"}
                  sub={s.findings ? "latest analysis run" : "analysis not run yet"} />
            <Stat label="Findings to review" value={s.findings ? fmtNumber(s.findings.by_review_status.open || 0) : "—"}
                  sub={s.findings ? `${s.findings.by_review_status.confirmed || 0} confirmed · ${s.findings.by_review_status.dismissed || 0} dismissed` : ""} />
          </div>

          {s.events > 0 && (
            <div className="grid-2-1">
              <Card title={`Events per ${s.bucket}`}
                    actions={<Link to={`/cases/${caseId}/timeline`} className="small">Open timeline →</Link>}>
                <Plot height={240}
                  data={[{
                    type: "bar", x: s.histogram.map((b) => plotTime(b.t)), y: s.histogram.map((b) => b.count),
                    marker: { color: "#4c6ef5" }, hovertemplate: "%{x|%Y-%m-%d %H:%M} UTC<br>%{y} events<extra></extra>",
                  }]}
                  layout={{ bargap: 0.1, xaxis: { type: "date" } }}
                  onClick={(e) => {
                    const p = e.points?.[0];
                    if (!p) return;
                    const start = new Date(String(p.x).replace(" ", "T") + "Z");
                    const ms = { hour: 3600e3, day: 864e5, week: 6048e5 }[s.bucket];
                    navigate(`/cases/${caseId}/events?start=${start.toISOString()}&end=${new Date(start.getTime() + ms - 1).toISOString()}`);
                  }} />
                <p className="muted small">Click a bar to see that period's events. Empty bars are gaps in the logs.</p>
              </Card>
              <Card title="Event types">
                <Plot height={260}
                  data={[{
                    type: "bar", orientation: "h",
                    y: [...s.by_event_type].reverse().map((r) => r.value),
                    x: [...s.by_event_type].reverse().map((r) => r.count),
                    marker: { color: "#7a8cff" }, hovertemplate: "%{y}: %{x}<extra></extra>",
                  }]}
                  layout={{ margin: { l: 150, r: 10, t: 4, b: 30 } }}
                  onClick={(e) => e.points?.[0] && navigate(`/cases/${caseId}/events?event_type=${e.points[0].y}`)} />
              </Card>
            </div>
          )}

          {s.events > 0 && (
            <div className="grid-3">
              <TopList caseId={caseId} title="Top users" rows={s.by_user} param="user" />
              <TopList caseId={caseId} title="Top source IPs" rows={s.by_source_ip} param="ip" />
              <TopList caseId={caseId} title="Hosts" rows={s.by_host} param="host" extra={
                <p className="muted small">Timestamp confidence: {s.timestamp_confidence.map((t) => `${t.count} ${t.value}`).join(" · ")}</p>} />
            </div>
          )}
        </>
      )}

      <div className="grid-2">
        <EvidencePanel caseId={caseId} onChange={summary.reload} />
        <AnalysisPanel caseId={caseId} findings={s?.findings} onDone={summary.reload} />
      </div>
    </div>
  );
}

function TopList({ caseId, title, rows, param, extra }) {
  const max = Math.max(1, ...rows.map((r) => r.count));
  return (
    <Card title={title}>
      {!rows.length && <Empty>None recorded</Empty>}
      <ul className="toplist">
        {rows.map((r) => (
          <li key={r.value}>
            <Link to={`/cases/${caseId}/events?${param}=${encodeURIComponent(r.value)}`}>{r.value}</Link>
            <span className="bar" style={{ width: `${(r.count / max) * 100}%` }} />
            <span className="count">{r.count}</span>
          </li>
        ))}
      </ul>
      {extra}
    </Card>
  );
}

function EvidencePanel({ caseId, onChange }) {
  const { can } = useAuth();
  const list = useApi(`/cases/${caseId}/evidence`, null, {
    poll: 1500, shouldPoll: (rows) => rows.some((r) => busy(r.status)),
  });
  const [uploading, setUploading] = useState(false);
  const [error, setError] = useState(null);
  const [verify, setVerify] = useState({});
  const [historyFor, setHistoryFor] = useState(null);
  const fileRef = useRef();
  const prevBusy = useRef(false);

  // refresh the summary once parsing finishes
  const nowBusy = (list.data || []).some((r) => busy(r.status));
  useEffect(() => {
    if (prevBusy.current && !nowBusy) onChange();
    prevBusy.current = nowBusy;
  }, [nowBusy, onChange]);

  const upload = async (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setUploading(true);
    setError(null);
    const form = new FormData();
    form.append("file", file);
    try {
      await api(`/cases/${caseId}/evidence`, { method: "POST", form });
      list.reload();
    } catch (err) {
      setError(err);
    } finally {
      setUploading(false);
      fileRef.current.value = "";
    }
  };

  const runVerify = async (id) => {
    setVerify((v) => ({ ...v, [id]: "checking" }));
    try {
      const r = await api(`/evidence/${id}/verify`);
      setVerify((v) => ({ ...v, [id]: r.match ? "match" : "MISMATCH" }));
    } catch {
      setVerify((v) => ({ ...v, [id]: "error" }));
    }
  };

  return (
    <Card title="Evidence"
          actions={can("investigator") && (
            <label className={`button primary ${uploading ? "disabled" : ""}`}>
              {uploading ? "Uploading…" : "Upload log file"}
              <input ref={fileRef} type="file" accept=".evtx,.log,.txt,.jsonl,.json" hidden onChange={upload} disabled={uploading} />
            </label>
          )}>
      <ErrorBox error={error || list.error} />
      {list.data && !list.data.length && <Empty>No evidence yet. Supported: .evtx, .log, .txt (syslog), .jsonl / .json (Windows events)</Empty>}
      {list.data?.length > 0 && (
        <table className="table compact">
          <thead><tr><th>File</th><th>Status</th><th>Events</th><th>SHA-256</th><th /></tr></thead>
          <tbody>
            {list.data.map((r) => (
              <tr key={r.evidence_id}>
                <td>
                  <div className="strong">{r.original_filename}</div>
                  <div className="muted small">{r.log_type} · {fmtBytes(r.size_bytes)} · {fmtTime(r.uploaded_at, { seconds: false })}</div>
                </td>
                <td>
                  <Status value={r.status} />
                  {r.parse_errors > 0 && <div className="muted small" title={r.error || ""}>{r.parse_errors} bad lines</div>}
                </td>
                <td>{fmtNumber(r.event_count)}</td>
                <td><code title={r.sha256}>{short(r.sha256, 12)}</code>
                  {verify[r.evidence_id] && (
                    <div className={`small ${verify[r.evidence_id] === "match" ? "ok-text" : "bad-text"}`}>
                      {verify[r.evidence_id] === "match" ? "✓ hash matches" : verify[r.evidence_id]}
                    </div>)}
                </td>
                <td className="nowrap">
                  <button className="ghost small" onClick={() => runVerify(r.evidence_id)}>Verify</button>
                  <button className="ghost small" onClick={() => setHistoryFor(r)}>History</button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      <Drawer open={Boolean(historyFor)} onClose={() => setHistoryFor(null)}
              title={`Provenance · ${historyFor?.original_filename || ""}`}>
        {historyFor && <History evidenceId={historyFor.evidence_id} />}
      </Drawer>
    </Card>
  );
}

function History({ evidenceId }) {
  const { data, error, loading } = useApi(`/evidence/${evidenceId}/history`);
  if (loading) return <Spinner />;
  if (error) return <ErrorBox error={error} />;
  return (
    <ol className="history">
      {data.map((s) => (
        <li key={s.step_id}>
          <div><strong>{s.step.replaceAll("_", " ")}</strong> <span className="muted">· {fmtTime(s.at)}</span></div>
          {s.details && <pre className="raw small">{JSON.stringify(s.details, null, 2)}</pre>}
        </li>
      ))}
    </ol>
  );
}

function AnalysisPanel({ caseId, findings, onDone }) {
  const { can } = useAuth();
  const runs = useApi(`/cases/${caseId}/analysis`, null, {
    poll: 1500, shouldPoll: (rows) => rows.some((r) => busy(r.status)),
  });
  const [error, setError] = useState(null);
  const latest = runs.data?.[0];
  const prevBusy = useRef(false);
  const nowBusy = Boolean(latest && busy(latest.status));
  useEffect(() => {
    if (prevBusy.current && !nowBusy) onDone();
    prevBusy.current = nowBusy;
  }, [nowBusy, onDone]);

  const start = async () => {
    setError(null);
    try {
      await api(`/cases/${caseId}/analysis`, { method: "POST", json: {} });
      runs.reload();
    } catch (e) {
      setError(e);
    }
  };

  const sum = latest?.summary;
  return (
    <Card title="Analysis"
          actions={can("investigator") && (
            <button className="primary" onClick={start} disabled={nowBusy}>
              {nowBusy ? "Running…" : latest ? "Run again" : "Run analysis"}
            </button>
          )}>
      <ErrorBox error={error || runs.error} />
      {!latest && <Empty>Not run yet. Rules, anomaly detection and correlation run over every event in the case.</Empty>}
      {latest && (
        <div className="stack">
          <p className="small">
            Latest run <Status value={latest.status} /> · {fmtTime(latest.started_at)} · engine v{latest.engine_version}
            {sum && <> · {fmtNumber(sum.events_analyzed)} events in {sum.seconds}s</>}
          </p>
          {latest.error && <div className="error-box">{latest.error}</div>}
          {findings && (
            <div className="sev-row">
              {[...SEVERITIES].reverse().map((sv) => (
                <Link key={sv} to={`/cases/${caseId}/findings?severity=${sv}`} className="sev-chip"
                      style={{ "--c": SEVERITY_COLORS[sv] }}>
                  <span>{findings.by_severity[sv] || 0}</span>{sv}
                </Link>
              ))}
            </div>
          )}
          {sum?.anomaly && (
            <p className="muted small">
              Anomaly detection: {sum.anomaly.status}
              {sum.anomaly.windows !== undefined && ` · ${sum.anomaly.windows} windows`}
              {sum.anomaly.reason && ` · ${sum.anomaly.reason}`}
            </p>
          )}
          {findings && <Link to={`/cases/${caseId}/findings`} className="button">Review findings →</Link>}
          {runs.data.length > 1 && <p className="muted small">{runs.data.length} runs in total.</p>}
        </div>
      )}
    </Card>
  );
}
