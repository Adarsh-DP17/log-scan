// Display helpers. All times are shown in UTC, matching how the backend stores them.

// The API sends UTC times. Some (SQLite) arrive without a "Z"; JavaScript would read those
// as the viewer's LOCAL time and shift them, so add the Z when no timezone is present.
export function parseUtc(iso) {
  if (!iso) return null;
  const s = String(iso);
  return new Date(/[zZ]|[+-]\d{2}:?\d{2}$/.test(s) ? s : `${s}Z`);
}

// Plotly ignores timezones in date strings, so give it plain UTC: "2026-11-29T02:13:01.000"
export const plotTime = (iso) => parseUtc(iso)?.toISOString().slice(0, 23);

export function fmtTime(iso, { seconds = true } = {}) {
  if (!iso) return "—";
  const d = parseUtc(iso);
  if (Number.isNaN(d.getTime())) return iso;
  const s = d.toISOString().replace("T", " ");
  return (seconds ? s.slice(0, 19) : s.slice(0, 16)) + " UTC";
}

export function fmtNumber(n) {
  return n === null || n === undefined ? "—" : Number(n).toLocaleString("en-US");
}

export function fmtBytes(n) {
  if (!n && n !== 0) return "—";
  const units = ["B", "KB", "MB", "GB"];
  let i = 0;
  let v = n;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i += 1;
  }
  return `${v.toFixed(i ? 1 : 0)} ${units[i]}`;
}

export const SEVERITIES = ["info", "low", "medium", "high", "critical"];

export const SEVERITY_COLORS = {
  info: "#8a94a6",
  low: "#4c8bf5",
  medium: "#e0a100",
  high: "#ec6a2e",
  critical: "#d63c3c",
  notice: "#7a6ff0",
  warning: "#e0a100",
  error: "#ec6a2e",
  verbose: "#b8bfcc",
};

export const short = (id, n = 8) => (id ? `${id.slice(0, n)}…` : "—");
