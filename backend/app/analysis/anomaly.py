"""Baseline anomaly detection (PRD 10.2): feature extraction + Isolation Forest.

Unit of analysis: one (host, user) pair in one time window (default 1 hour).
Isolation Forest scores how easy each window is to isolate from the rest. It does NOT
understand event order; its usefulness depends on how representative the data is.
Each finding says which features made the window unusual, compared with the median window.
"""
from collections import defaultdict
from datetime import datetime, timedelta, timezone

import numpy as np
from sklearn.ensemble import IsolationForest

from .base import AnalysisParams, Draft, Ev, entities_of, time_range

FEATURES = [
    "events",
    "failed_logins",
    "successful_logins",
    "distinct_source_ips",
    "privileged_commands",
    "process_starts",
    "file_operations",
    "account_changes",
    "distinct_event_types",
    "error_or_warning",
    "off_hours",
]
FAILED = {"auth_failure", "logon_failure"}
SUCCESS = {"auth_success", "logon_success"}
PRIV = {"privilege_escalation", "special_privileges_assigned", "explicit_credential_logon"}
PROC = {"process_creation"}
FILES = {"file_create", "file_delete", "file_access", "file_time_changed", "file_stream_created"}
ACCOUNTS = {"user_created", "user_deleted", "group_member_added"}


def _bucket(ts: datetime, minutes: int) -> datetime:
    epoch = int(ts.timestamp()) // (minutes * 60) * (minutes * 60)
    return datetime.fromtimestamp(epoch, tz=timezone.utc)


def build_windows(events: list[Ev], p: AnalysisParams):
    groups: dict[tuple, list[Ev]] = defaultdict(list)
    for e in events:
        if e.ts:
            groups[(e.host or "-", e.user or "-", _bucket(e.ts, p.anomaly_window_minutes))].append(e)
    keys = sorted(groups, key=lambda k: (k[2], k[0], k[1]))
    rows = []
    for host, user, start in keys:
        evs = groups[(host, user, start)]
        types = [e.event_type for e in evs]
        rows.append([
            len(evs),
            sum(t in FAILED for t in types),
            sum(t in SUCCESS for t in types),
            len({e.source_ip for e in evs if e.source_ip}),
            sum(t in PRIV for t in types),
            sum(t in PROC for t in types),
            sum(t in FILES for t in types),
            sum(t in ACCOUNTS for t in types),
            len(set(types)),
            sum((e.severity or "") in ("warning", "error", "critical") for e in evs),
            int(not (p.business_hours_start <= start.hour < p.business_hours_end)),
        ])
    return keys, groups, np.array(rows, dtype=float)


def _explain(x: np.ndarray, X: np.ndarray) -> list[dict]:
    """Which features are furthest from typical, using a robust z-score (median / MAD)."""
    med = np.median(X, axis=0)
    mad = np.median(np.abs(X - med), axis=0) * 1.4826
    scale = np.where(mad > 0, mad, np.maximum(X.std(axis=0), 1.0))
    z = (x - med) / scale
    top = np.argsort(-np.abs(z))[:3]
    return [{"feature": FEATURES[i], "value": float(x[i]), "typical": float(med[i]), "z": round(float(z[i]), 2)}
            for i in top if abs(z[i]) >= 1.0]


def score_windows(X: np.ndarray, p: AnalysisParams) -> tuple[np.ndarray, np.ndarray]:
    """Fit Isolation Forest; return (labels, scores) with -1 = flagged and higher score = more anomalous."""
    model = IsolationForest(n_estimators=200, contamination=p.anomaly_contamination, random_state=42)
    labels = model.fit_predict(X)
    return labels, -model.score_samples(X)


def detect_anomalies(events: list[Ev], p: AnalysisParams) -> tuple[list[Draft], dict]:
    if not p.anomaly_enabled:
        return [], {"status": "disabled"}
    keys, groups, X = build_windows(events, p)
    if len(keys) < p.anomaly_min_windows:
        return [], {"status": "skipped", "reason": f"only {len(keys)} windows; need {p.anomaly_min_windows} "
                                                   "for a meaningful baseline", "windows": len(keys)}

    labels, raw = score_windows(X, p)
    span = raw.max() - raw.min()
    norm = (raw - raw.min()) / span if span > 0 else np.zeros_like(raw)

    drafts = []
    for idx in np.where(labels == -1)[0]:
        host, user, start = keys[idx]
        evs = sorted(groups[keys[idx]], key=lambda e: e.ts)
        reasons = _explain(X[idx], X)
        score = round(float(norm[idx]), 3)
        first, last = time_range(evs)
        drafts.append(Draft(
            kind="anomaly", detector="isolation_forest", detector_version="1.0.0",
            title=(f"Unusual activity for {user} on {host}" if user != "-" else f"Unusual activity on {host} (no user)")
                  + f" ({start:%Y-%m-%d %H:%M} UTC)",
            severity="medium" if score >= 0.8 else "low",
            score=score,
            explanation={
                "method": "Isolation Forest over per-(host, user) activity windows",
                "window": {"host": host, "user": user, "start": start.isoformat(),
                           "minutes": p.anomaly_window_minutes},
                "anomaly_score": score,
                "top_features": reasons,
                "features": dict(zip(FEATURES, map(float, X[idx]))),
                "limitation": "Statistical outlier, not proof of malicious activity. "
                              "The model does not consider the order of events.",
            },
            events=[(e.event_id, "member") for e in evs[:500]],
            first_seen=first, last_seen=last, entities=entities_of(evs),
            times=[e.ts for e in evs if e.ts],
        ))
    summary = {"status": "completed", "windows": len(keys), "flagged": len(drafts),
               "contamination": p.anomaly_contamination, "features": FEATURES}
    return drafts, summary
