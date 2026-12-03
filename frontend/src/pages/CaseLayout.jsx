import { Link, NavLink, Outlet, useParams } from "react-router-dom";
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
