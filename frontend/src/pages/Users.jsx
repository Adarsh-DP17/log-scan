import { useState } from "react";
import { api } from "../api";
import { useAuth } from "../auth";
import { Card, ErrorBox, Spinner, Status } from "../components/ui";
import { fmtTime } from "../format";
import { useApi } from "../useApi";

export default function Users() {
  const { user: me } = useAuth();
  const { data, error, loading, reload } = useApi("/users");
  const [form, setForm] = useState({ username: "", password: "", role: "analyst" });
  const [formError, setFormError] = useState(null);
  const [rowError, setRowError] = useState(null);

  const create = async (e) => {
    e.preventDefault();
    setFormError(null);
    try {
      await api("/users", { method: "POST", json: form });
      setForm({ username: "", password: "", role: "analyst" });
      reload();
    } catch (err) {
      setFormError(err);
    }
  };

  const patch = async (id, json) => {
    setRowError(null);
    try {
      await api(`/users/${id}`, { method: "PATCH", json });
      reload();
    } catch (err) {
      setRowError(err);
    }
  };

  return (
    <div className="page">
      <div className="page-head"><h1>Users</h1></div>
      <div className="grid-2-1">
        <Card>
          {loading && <Spinner />}
          <ErrorBox error={error || rowError} />
          {data && (
            <table className="table">
              <thead><tr><th>Username</th><th>Role</th><th>Status</th><th>Created</th><th /></tr></thead>
              <tbody>
                {data.map((u) => (
                  <tr key={u.user_id} className={u.is_active ? "" : "dimmed"}>
                    <td className="strong">{u.username}{u.user_id === me.user_id && <span className="muted"> (you)</span>}</td>
                    <td>
                      <select value={u.role} disabled={u.user_id === me.user_id}
                              onChange={(e) => patch(u.user_id, { role: e.target.value })}>
                        <option value="analyst">analyst</option>
                        <option value="investigator">investigator</option>
                        <option value="admin">admin</option>
                      </select>
                    </td>
                    <td><Status value={u.is_active}>{u.is_active ? "active" : "deactivated"}</Status></td>
                    <td className="nowrap">{fmtTime(u.created_at, { seconds: false })}</td>
                    <td>
                      {u.user_id !== me.user_id && (
                        <button className="ghost small" onClick={() => patch(u.user_id, { is_active: !u.is_active })}>
                          {u.is_active ? "Deactivate" : "Reactivate"}
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </Card>
        <Card title="Add user">
          <form className="form" onSubmit={create}>
            <label>Username<input value={form.username} pattern="[A-Za-z0-9_.\-]{3,100}" required
                                  onChange={(e) => setForm({ ...form, username: e.target.value })} /></label>
            <label>Password <span className="muted small">(min 10 characters)</span>
              <input type="password" minLength={10} required value={form.password}
                     onChange={(e) => setForm({ ...form, password: e.target.value })} /></label>
            <label>Role
              <select value={form.role} onChange={(e) => setForm({ ...form, role: e.target.value })}>
                <option value="analyst">analyst: read only</option>
                <option value="investigator">investigator: cases, uploads, reviews</option>
                <option value="admin">admin: everything + users</option>
              </select>
            </label>
            <button className="primary">Create user</button>
            <ErrorBox error={formError} />
          </form>
        </Card>
      </div>
    </div>
  );
}
