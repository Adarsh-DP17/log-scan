import { fmtTime } from "../format";
import { useApi } from "../useApi";
import { ErrorBox, KeyValue, SeverityBadge, Spinner, Status } from "./ui";

// Everything about one normalized event, including the original source record (PRD FR-09).
export default function EventDetail({ eventId }) {
  const { data: ev, error, loading } = useApi(eventId ? `/events/${eventId}` : null);
  if (loading) return <Spinner />;
  if (error) return <ErrorBox error={error} />;
  if (!ev) return null;
  return (
    <div className="stack">
      <KeyValue
        rows={[
          ["Time (UTC)", fmtTime(ev.timestamp_utc)],
          ["Original timestamp", ev.original_timestamp],
          ["Timestamp confidence", <Status key="c" value={ev.timestamp_confidence === "exact" ? "parsed" : "pending"}>
            {ev.timestamp_confidence}</Status>],
          ["Event type", <code key="t">{ev.event_type}</code>],
          ["Severity", <SeverityBadge key="s" value={ev.severity} />],
          ["Host", ev.host],
          ["User", ev.user],
          ["Process", ev.process ? `${ev.process}${ev.process_id ? ` (PID ${ev.process_id})` : ""}` : null],
          ["File", ev.file_path],
          ["Source IP", ev.source_ip],
          ["Destination IP", ev.destination_ip],
          ["Source", ev.source],
          ["Message", ev.message],
        ]}
      />
      <div>
        <h4>Original record <span className="muted">· {ev.raw_record_reference} in evidence {ev.evidence_id.slice(0, 8)}…</span></h4>
        <pre className="raw">{ev.raw_record}</pre>
      </div>
      {ev.extra && (
        <details>
          <summary>Extra parsed fields</summary>
          <pre className="raw">{JSON.stringify(ev.extra, null, 2)}</pre>
        </details>
      )}
      <p className="muted small">
        Parsed by {ev.parser_name} v{ev.parser_version} · event {ev.event_id}
      </p>
    </div>
  );
}
