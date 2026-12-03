import { useState } from "react";
import { useOutletContext } from "react-router-dom";
import { Card, Empty, ErrorBox, Pager, Spinner, Status } from "../components/ui";
import { fmtTime } from "../format";
import { useApi } from "../useApi";

// Who did what in this case (PRD FR-11). Read-only: the database rejects edits to this table.
const LIMIT = 50;

export default function Audit() {
  const { caseId } = useOutletContext();
  const [offset, setOffset] = useState(0);
  const { data, error, loading } = useApi(`/cases/${caseId}/audit`, { limit: LIMIT, offset });

  return (
    <Card title="Audit trail" actions={data && <Pager total={data.total} limit={LIMIT} offset={offset} onChange={setOffset} />}>
      {loading && <Spinner />}
      <ErrorBox error={error} />
      {data && !data.total && <Empty>No recorded actions yet.</Empty>}
      {data?.items.length > 0 && (
        <table className="table compact">
          <thead><tr><th>Time (UTC)</th><th>User</th><th>Action</th><th>Result</th><th>Resource</th><th>Details</th><th>IP</th></tr></thead>
          <tbody>
            {data.items.map((a) => (
              <tr key={a.audit_id}>
                <td className="nowrap">{fmtTime(a.at)}</td>
                <td>{a.username || "—"}</td>
                <td><code>{a.action}</code></td>
                <td><Status value={a.success}>{a.success ? "ok" : "denied/failed"}</Status></td>
                <td className="muted">{a.resource_type ? `${a.resource_type} ${a.resource_id?.slice(0, 8)}…` : "—"}</td>
                <td className="truncate" title={a.details ? JSON.stringify(a.details) : ""}>
                  {a.details ? JSON.stringify(a.details) : "—"}
                </td>
                <td className="muted">{a.client_ip || "—"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </Card>
  );
}
