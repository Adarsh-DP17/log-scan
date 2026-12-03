import { useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { api } from "../api";
import { useAuth } from "../auth";
import { Card, Empty, ErrorBox, Spinner } from "../components/ui";
import { fmtTime } from "../format";
import { useApi } from "../useApi";

export default function Cases() {
  const { can } = useAuth();
  const { data: cases, error, loading } = useApi("/cases");
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [createError, setCreateError] = useState(null);
  const [filter, setFilter] = useState("");
  const navigate = useNavigate();

  const create = async (e) => {
    e.preventDefault();
    setCreateError(null);
    try {
      const c = await api("/cases", { method: "POST", json: { name, description: description || null } });
      navigate(`/cases/${c.case_id}`);
    } catch (err) {
      setCreateError(err);
    }
  };

  const shown = (cases || []).filter((c) =>
    `${c.name} ${c.description || ""}`.toLowerCase().includes(filter.toLowerCase()));

  return (
    <div className="page">
      <div className="page-head">
        <h1>Cases</h1>
        <input className="search" placeholder="Filter cases…" value={filter} onChange={(e) => setFilter(e.target.value)} />
      </div>
      <div className="grid-2-1">
        <Card>
          {loading && <Spinner />}
          <ErrorBox error={error} />
          {cases && !shown.length && <Empty>No cases yet.</Empty>}
          {shown.length > 0 && (
            <table className="table">
              <thead><tr><th>Name</th><th>Description</th><th>Created</th></tr></thead>
              <tbody>
                {shown.map((c) => (
                  <tr key={c.case_id} className="clickable" onClick={() => navigate(`/cases/${c.case_id}`)}>
                    <td><Link to={`/cases/${c.case_id}`} className="strong">{c.name}</Link></td>
                    <td className="muted">{c.description || "—"}</td>
                    <td className="nowrap">{fmtTime(c.created_at, { seconds: false })}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </Card>
        {can("investigator") && (
          <Card title="New case">
            <form className="form" onSubmit={create}>
              <label>Name<input value={name} onChange={(e) => setName(e.target.value)} required maxLength={200} /></label>
              <label>Description<textarea rows={3} value={description} onChange={(e) => setDescription(e.target.value)} /></label>
              <button className="primary" disabled={!name.trim()}>Create case</button>
              <ErrorBox error={createError} />
            </form>
          </Card>
        )}
      </div>
    </div>
  );
}
