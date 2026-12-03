import { useState } from "react";
import { Link, NavLink, Outlet, useParams } from "react-router-dom";
import { download } from "../api";
import { useAuth } from "../auth";
import { ErrorBox, Spinner } from "../components/ui";
import { useApi } from "../useApi";

export default function CaseLayout() {
  const { caseId } = useParams();
  const { can } = useAuth();
  const { data: c, error, loading } = useApi(`/cases/${caseId}`);
  if (loading) return <Spinner />;
  if (error) return <div className="page"><ErrorBox error={error} /></div>;

  const tabs = [
    ["", "Overview"],
    ["events", "Events"],
    ["timeline", "Timeline"],
    ["findings", "Findings"],
    ...(can("investigator") ? [["audit", "Audit trail"]] : []),
  ];
  return (
    <div className="page">
      <div className="crumbs"><Link to="/">Cases</Link> / <span>{c.name}</span></div>
      <div className="page-head">
        <div>
          <h1>{c.name}</h1>
          {c.description && <p className="muted">{c.description}</p>}
        </div>
        <Exports caseId={caseId} />
      </div>
      <nav className="tabs">
        {tabs.map(([path, label]) => (
          <NavLink key={label} to={path ? `/cases/${caseId}/${path}` : `/cases/${caseId}`} end={!path}>
            {label}
          </NavLink>
        ))}
      </nav>
      <Outlet context={{ caseId, caseInfo: c }} />
    </div>
  );
}

// PDF report and CSV exports (PRD FR-10). Every export is recorded in the audit log.
function Exports({ caseId }) {
  const [busy, setBusy] = useState("");
  const [msg, setMsg] = useState(null);
  const run = async (key, path) => {
    setBusy(key);
    setMsg(null);
    try {
      const r = await download(path);
      setMsg({ ok: true, text: r.sha256 ? `${r.name} · SHA-256 ${r.sha256.slice(0, 16)}…` : r.name, full: r.sha256 });
    } catch (e) {
      setMsg({ ok: false, text: e.message });
    } finally {
      setBusy("");
    }
  };
  return (
    <div className="exports">
      <div className="export-buttons">
        <button className="primary" disabled={!!busy} onClick={() => run("pdf", `/cases/${caseId}/report.pdf`)}>
          {busy === "pdf" ? "Building report…" : "PDF report"}
        </button>
        <button disabled={!!busy} onClick={() => run("ev", `/cases/${caseId}/export/events.csv`)}>
          {busy === "ev" ? "Exporting…" : "Events CSV"}
        </button>
        <button disabled={!!busy} onClick={() => run("fi", `/cases/${caseId}/export/findings.csv`)}>
          {busy === "fi" ? "Exporting…" : "Findings CSV"}
        </button>
      </div>
      {msg && <div className={`small ${msg.ok ? "muted" : "bad-text"}`} title={msg.full || ""}>{msg.ok ? "✓ " : ""}{msg.text}</div>}
    </div>
  );
}
