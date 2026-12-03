// Small shared UI pieces.
import { useEffect, useRef } from "react";
import { SEVERITY_COLORS } from "../format";

export function SeverityBadge({ value }) {
  if (!value) return <span className="muted">—</span>;
  return (
    <span className="badge" style={{ "--c": SEVERITY_COLORS[value] || "#8a94a6" }}>
      {value}
    </span>
  );
}

const STATUS_CLASS = {
  parsed: "ok", completed: "ok", confirmed: "ok", true: "ok",
  failed: "bad", dismissed: "dim", false: "bad",
  pending: "wait", processing: "wait", running: "wait", open: "wait",
};

export function Status({ value, children }) {
  return <span className={`status ${STATUS_CLASS[String(value)] || ""}`}>{children ?? String(value)}</span>;
}

export function Spinner({ label = "Loading…" }) {
  return <div className="spinner">{label}</div>;
}

export function ErrorBox({ error }) {
  if (!error) return null;
  return <div className="error-box">{error.status ? `${error.status}: ` : ""}{error.message}</div>;
}

export function Empty({ children }) {
  return <div className="empty">{children}</div>;
}

export function Card({ title, actions, children, className = "" }) {
  return (
    <section className={`card ${className}`}>
      {(title || actions) && (
        <header className="card-head">
          <h3>{title}</h3>
          <div className="card-actions">{actions}</div>
        </header>
      )}
      {children}
    </section>
  );
}

export function Stat({ label, value, sub, tone }) {
  return (
    <div className={`stat ${tone || ""}`}>
      <div className="stat-label">{label}</div>
      <div className="stat-value">{value}</div>
      {sub && <div className="stat-sub">{sub}</div>}
    </div>
  );
}

export function Drawer({ open, onClose, title, children, level = 0 }) {
  const ref = useRef(null);
  useEffect(() => {
    if (!open) return undefined;
    // with stacked drawers, Escape closes only the one on top
    const onKey = (e) => {
      const all = document.querySelectorAll(".drawer-wrap");
      if (e.key === "Escape" && all[all.length - 1] === ref.current) onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open, onClose]);
  if (!open) return null;
  return (
    <div className="drawer-wrap" ref={ref} style={{ zIndex: 50 + level * 10 }}>
      <div className="drawer-backdrop" onClick={onClose} />
      <aside className="drawer" style={{ width: level ? "min(720px, 92vw)" : "min(860px, 96vw)" }}>
        <header className="drawer-head">
          <h2>{title}</h2>
          <button className="ghost" onClick={onClose} aria-label="Close">✕</button>
        </header>
        <div className="drawer-body">{children}</div>
      </aside>
    </div>
  );
}

export function Pager({ total, limit, offset, onChange }) {
  if (!total) return null;
  const from = offset + 1;
  const to = Math.min(offset + limit, total);
  return (
    <div className="pager">
      <span className="muted">
        {from}–{to} of {total.toLocaleString("en-US")}
      </span>
      <button className="ghost" disabled={offset === 0} onClick={() => onChange(Math.max(0, offset - limit))}>
        ← Prev
      </button>
      <button className="ghost" disabled={to >= total} onClick={() => onChange(offset + limit)}>
        Next →
      </button>
    </div>
  );
}

export function KeyValue({ rows }) {
  return (
    <dl className="kv">
      {rows
        .filter(([, v]) => v !== undefined)
        .map(([k, v]) => (
          <div key={k}>
            <dt>{k}</dt>
            <dd>{v === null || v === "" ? <span className="muted">—</span> : v}</dd>
          </div>
        ))}
    </dl>
  );
}
