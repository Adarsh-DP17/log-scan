import { useEffect, useState } from "react";
import { api } from "../api";
import { useAuth } from "../auth";
import { fmtTime } from "../format";
import { useApi } from "../useApi";
import { ErrorBox, KeyValue, SeverityBadge, Spinner, Status } from "./ui";

// One finding: why it fired, which events back it, and the investigator's review.
// Automated output and the human decision are shown in separate sections (PRD 10.4).
export default function FindingDetail({ findingId, onOpenEvent, onOpenFinding, onReviewed }) {
  const { can } = useAuth();
  const { data: f, error, loading, setData } = useApi(findingId ? `/findings/${findingId}` : null);

  if (loading) return <Spinner />;
  if (error) return <ErrorBox error={error} />;
  if (!f) return null;
  const x = f.explanation || {};

  return (
    <div className="stack">
      <div className="finding-head">
        <SeverityBadge value={f.severity} />
        <span className="pill">{f.kind}</span>
        <code>{f.detector} v{f.detector_version}</code>
        {f.confidence && <span className="pill">confidence: {f.confidence}</span>}
        {f.score !== null && f.kind === "anomaly" && <span className="pill">score {f.score.toFixed(2)}</span>}
      </div>

      <section className="panel auto">
        <h4>Why this was flagged <span className="muted small">· automated, not a conclusion</span></h4>
        {x.logic && <p>{x.logic}</p>}
        {x.method && <p>{x.method}</p>}
        <Explanation f={f} x={x} onOpenFinding={onOpenFinding} />
        {x.limitation && <p className="limitation">⚠ {x.limitation}</p>}
        <KeyValue
          rows={[
            ["First seen", fmtTime(f.first_seen)],
            ["Last seen", fmtTime(f.last_seen)],
            ...Object.entries(f.entities || {}).map(([k, v]) => [k, v.join(", ")]),
          ]}
        />
      </section>

      <section>
        <h4>
          Source events <span className="muted small">· {f.events_shown} of {f.event_count} shown · triggers first, then oldest first</span>
        </h4>
        <table className="table compact">
          <thead>
            <tr><th>Role</th><th>Time (UTC)</th><th>Type</th><th>User</th><th>Source IP</th><th>Record</th></tr>
          </thead>
          <tbody>
            {f.events.map((e) => (
              <tr key={e.event_id} className="clickable" onClick={() => onOpenEvent(e.event_id)}>
                <td><span className={`role role-${e.role}`}>{e.role}</span></td>
                <td className="nowrap">{fmtTime(e.timestamp_utc)}</td>
                <td><code>{e.event_type}</code></td>
                <td>{e.user || "—"}</td>
                <td>{e.source_ip || "—"}</td>
                <td className="muted">{e.raw_record_reference}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>

      <Review f={f} canReview={can("investigator")} onSaved={(updated) => {
        setData({ ...f, ...updated });
        onReviewed?.(updated);
      }} />
    </div>
  );
}

function Explanation({ f, x, onOpenFinding }) {
  if (f.kind === "anomaly" && x.top_features) {
    return (
      <table className="table compact">
        <thead><tr><th>Feature</th><th>This window</th><th>Typical (median)</th><th>Robust z</th></tr></thead>
        <tbody>
          {x.top_features.map((t) => (
            <tr key={t.feature}><td>{t.feature.replaceAll("_", " ")}</td><td>{t.value}</td><td>{t.typical}</td>
              <td className={Math.abs(t.z) >= 3 ? "strong" : ""}>{t.z}</td></tr>
          ))}
        </tbody>
      </table>
    );
  }
  if (f.kind === "correlation") {
    return (
      <>
        <ol className="sequence">
          {f.members.map((m) => (
            <li key={m.finding_id}>
              <button className="linklike" onClick={() => onOpenFinding?.(m.finding_id)}>
                <SeverityBadge value={m.severity} /> {m.title}
              </button>
              <span className="muted small"> {fmtTime(m.first_seen)}</span>
            </li>
          ))}
        </ol>
        <details>
          <summary>{x.links?.length || 0} links and their basis</summary>
          <table className="table compact">
            <thead><tr><th>From → To</th><th>Type</th><th>Shared</th><th>Gap (min)</th></tr></thead>
            <tbody>
              {(x.links || []).map((l, i) => (
                <tr key={i}>
                  <td>#{l.from + 1} → #{l.to + 1}</td>
                  <td><span className={`pill ${l.type}`}>{l.type}</span></td>
                  <td>{l.shared.join(", ")}</td>
                  <td>{l.gap_minutes}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {x.ignored_shared_ips?.length > 0 && (
            <p className="muted small">Ignored shared IPs: {x.ignored_shared_ips.join(", ")}</p>
          )}
        </details>
      </>
    );
  }
  const skip = new Set(["rule", "logic", "limitation", "method", "correlation_id"]);
  const rest = Object.entries(x).filter(([k]) => !skip.has(k));
  if (!rest.length) return null;
  return (
    <KeyValue rows={rest.map(([k, v]) => [k.replaceAll("_", " "),
      Array.isArray(v) && v.every((i) => typeof i !== "object") ? v.join(", ")
        : typeof v === "object" && v !== null ? <code key={k}>{JSON.stringify(v)}</code> : String(v)])} />
  );
}

function Review({ f, canReview, onSaved }) {
  const [status, setStatus] = useState(f.review_status);
  const [note, setNote] = useState(f.review_note || "");
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState(null);
  useEffect(() => {
    setStatus(f.review_status);
    setNote(f.review_note || "");
  }, [f.finding_id, f.review_status, f.review_note]);

  const save = async () => {
    setSaving(true);
    setError(null);
    try {
      onSaved(await api(`/findings/${f.finding_id}/review`, { method: "PATCH", json: { status, note: note || null } }));
    } catch (e) {
      setError(e);
    } finally {
      setSaving(false);
    }
  };

  return (
    <section className="panel human">
      <h4>Investigator review</h4>
      <p className="small">
        Status: <Status value={f.review_status} />
        {f.reviewed_at && <span className="muted"> · {fmtTime(f.reviewed_at)}</span>}
      </p>
      {f.review_note && <p className="note">“{f.review_note}”</p>}
      {canReview ? (
        <div className="review-form">
          <div className="segmented">
            {["open", "confirmed", "dismissed"].map((s) => (
              <button key={s} className={status === s ? "on" : ""} onClick={() => setStatus(s)}>{s}</button>
            ))}
          </div>
          <textarea rows={2} placeholder="Note: why you confirmed or dismissed this" value={note}
                    onChange={(e) => setNote(e.target.value)} />
          <button className="primary" onClick={save} disabled={saving}>{saving ? "Saving…" : "Save review"}</button>
          <ErrorBox error={error} />
        </div>
      ) : (
        <p className="muted small">Analysts can read findings; investigators review them.</p>
      )}
    </section>
  );
}
