"""Event correlation (PRD 10.3): group findings that probably belong to the same activity.

Two findings are linked when they are close in time AND share something:
  identifier match  shared user, source IP, or (host + process ID)   -> strong
  heuristic match   only the same host, and very close in time        -> weak
Linked findings form a chain. The chain's confidence reflects its weakest kind of link,
and every link's basis is stored so an investigator can check it. A chain is a hypothesis,
not proof of causation.
"""
from collections import defaultdict

from .base import AnalysisParams, Draft, Ev, max_severity

IDENTIFIERS = ("user", "source_ip")
IGNORED_USERS = {"-", "SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE"}
SHARED_IP_MIN_USERS = 3  # an IP used by this many accounts is shared infrastructure (office NAT, proxy)


def shared_ips(events: list[Ev]) -> set[str]:
    users: dict[str, set] = defaultdict(set)
    for e in events:
        if e.source_ip and e.user:
            users[e.source_ip].add(e.user)
    return {ip for ip, u in users.items() if len(u) >= SHARED_IP_MIN_USERS}


def _gap_minutes(a: Draft, b: Draft) -> float | None:
    """Smallest time distance between any event of A and any event of B.
    Uses the events themselves, not the findings' overall time ranges: a finding that
    spans a whole day must not look "simultaneous" with everything in that day."""
    if not (a.times and b.times):
        return None
    i = j = 0
    best = None
    while i < len(a.times) and j < len(b.times):
        d = abs((a.times[i] - b.times[j]).total_seconds())
        best = d if best is None else min(best, d)
        if a.times[i] < b.times[j]:
            i += 1
        else:
            j += 1
    return best / 60


def _shared(a: Draft, b: Draft, ignored_ips: set[str]) -> list[str]:
    shared = []
    for key in IDENTIFIERS:
        common = set(a.entities.get(key, [])) & set(b.entities.get(key, []))
        if key == "user":
            common -= IGNORED_USERS
        else:
            common -= ignored_ips
        shared += [f"{key}={v}" for v in sorted(common)]
    return shared


def correlate(drafts: list[Draft], p: AnalysisParams, events: list[Ev] = ()) -> list[Draft]:
    ignored_ips = shared_ips(events)
    n = len(drafts)
    parent = list(range(n))

    def find(i):
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    edges = []
    for i in range(n):
        for j in range(i + 1, n):
            a, b = drafts[i], drafts[j]
            gap = _gap_minutes(a, b)
            if gap is None:
                continue
            shared = _shared(a, b, ignored_ips)
            same_host = set(a.entities.get("host", [])) & set(b.entities.get("host", []))
            if shared and gap <= p.correlation_identifier_gap_minutes:
                edges.append({"a": i, "b": j, "type": "identifier", "shared": shared, "gap_minutes": round(gap, 1)})
            elif same_host and gap <= p.correlation_heuristic_gap_minutes:
                edges.append({"a": i, "b": j, "type": "heuristic",
                              "shared": [f"host={h}" for h in sorted(same_host)], "gap_minutes": round(gap, 1)})
            else:
                continue
            parent[find(i)] = find(j)

    components: dict[int, list[int]] = {}
    for i in range(n):
        components.setdefault(find(i), []).append(i)

    out = []
    for members in components.values():
        if len(members) < 2:
            continue
        members.sort(key=lambda i: drafts[i].first_seen)
        mset = set(members)
        comp_edges = [e for e in edges if e["a"] in mset]
        kinds = {e["type"] for e in comp_edges}
        confidence = "high" if kinds == {"identifier"} else ("medium" if "identifier" in kinds else "low")
        detectors = [drafts[i].detector for i in members]
        hosts = sorted({h for i in members for h in drafts[i].entities.get("host", [])})
        event_ids, seen = [], set()
        for i in members:
            for eid, role in drafts[i].events:
                if role != "context" and eid not in seen:
                    seen.add(eid)
                    event_ids.append((eid, "member"))
        steps = " -> ".join(dict.fromkeys(detectors))
        out.append(Draft(
            kind="correlation", detector="correlator", detector_version="1.0.0",
            title=f"Possibly related activity on {', '.join(hosts) or 'unknown host'}: {steps}",
            severity=max_severity(drafts[i].severity for i in members),
            score={"high": 0.9, "medium": 0.6, "low": 0.3}[confidence],
            confidence=confidence,
            explanation={
                "method": "Findings linked by shared identifiers (user, source IP) within "
                          f"{p.correlation_identifier_gap_minutes} min, or same host within "
                          f"{p.correlation_heuristic_gap_minutes} min (heuristic).",
                "confidence_rule": "high = all links are identifier matches; medium = mixed; "
                                   "low = heuristic links only",
                "sequence": [{"position": k, "detector": drafts[i].detector, "title": drafts[i].title,
                              "first_seen": drafts[i].first_seen.isoformat() if drafts[i].first_seen else None}
                             for k, i in enumerate(members)],
                "links": [{"from": members.index(e["a"]), "to": members.index(e["b"]), "type": e["type"],
                           "shared": e["shared"], "gap_minutes": e["gap_minutes"]} for e in comp_edges][:200],
                "ignored_shared_ips": sorted(ignored_ips),
                "limitation": "A tentative sequence built from timing and shared identifiers. "
                              "It is not proof that one step caused the next.",
            },
            events=event_ids[:1000],
            first_seen=min(drafts[i].first_seen for i in members),
            last_seen=max((drafts[i].last_seen or drafts[i].first_seen) for i in members),
            entities={k: sorted({v for i in members for v in drafts[i].entities.get(k, [])})[:20]
                      for k in ("user", "host", "source_ip") if any(drafts[i].entities.get(k) for i in members)},
            members=members,
            times=sorted(t for i in members for t in drafts[i].times),
        ))
    return out
