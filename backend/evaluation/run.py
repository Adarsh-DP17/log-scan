"""Evaluation harness (PRD 13): measures Log Scan against ground truth on synthetic scenarios.

    cd backend
    python -m evaluation.run                 # 5 seeds -> ../docs/EVALUATION.md + evaluation/results.json
    python -m evaluation.run --seeds 10

Everything runs in memory (no database, no API) so results are fast and reproducible:
generate scenario -> write file -> hash -> parse -> analyze -> compare with labels.
"""
import argparse
import json
import os
import statistics
import tempfile
import time
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

from app.analysis import ENGINE_VERSION
from app.analysis.anomaly import build_windows, score_windows
from app.analysis.base import AnalysisParams, Ev, as_utc
from app.analysis.runner import analyze
from app.parsers import ParseError, detect_parser
from app.storage import sha256_of
from app.synthetic import SCENARIOS

TARGETS = {  # PRD section 13
    "integrity": 1.00, "parser_field_accuracy": 0.95, "anomaly_window_f1": 0.80,
    "timeline_ordering": 0.95, "traceability": 1.00,
}
FIELDS = ["timestamp_utc", "host", "user", "event_type", "process", "process_id", "file_path", "source_ip"]


def prf(tp: int, fp: int, fn: int) -> dict:
    p = tp / (tp + fp) if tp + fp else 0.0
    r = tp / (tp + fn) if tp + fn else 0.0
    f = 2 * p * r / (p + r) if p + r else 0.0
    return {"precision": p, "recall": r, "f1": f, "tp": tp, "fp": fp, "fn": fn}


def line_no(ref: str) -> int:
    return int(ref.split(":")[1])


def evaluate(name: str, seed: int, workdir: Path, contamination: float = 0.05) -> dict:
    s = SCENARIOS[name](seed)
    path = workdir / f"{seed}_{s.filename}"
    path.write_text(s.content)
    if s.file_mtime:
        os.utime(path, (s.file_mtime.timestamp(),) * 2)
    out: dict = {"scenario": name, "seed": seed, "lines": len(s.lines), "malicious_lines": len(s.malicious)}

    # 1. Evidence integrity: hash at ingest, re-hash after processing, and detect a 1-byte tamper
    h_ingest = sha256_of(path)
    t0 = time.perf_counter()
    parser = detect_parser(path)
    parsed, errors = [], 0
    for item in parser.parse(path):
        if isinstance(item, ParseError):
            errors += 1
        else:
            parsed.append(item)
    parse_s = time.perf_counter() - t0
    unchanged = sha256_of(path) == h_ingest
    tampered = workdir / f"tampered_{path.name}"
    raw = bytearray(path.read_bytes())
    raw[len(raw) // 2] ^= 0x01
    tampered.write_bytes(bytes(raw))
    tamper_detected = sha256_of(tampered) != h_ingest
    out["integrity"] = {"unchanged_match": unchanged, "tamper_detected": tamper_detected}

    # 2. Parser correctness, field by field, against the generator's truth
    ok = total = 0
    wrong = Counter()
    for e in parsed:
        truth = s.truth.get(line_no(e["raw_record_reference"]))
        if truth is None:
            continue
        for f in FIELDS:
            if f in truth:
                total += 1
                if e.get(f) == truth[f]:
                    ok += 1
                else:
                    wrong[f] += 1
    out["parser"] = {"name": parser.name, "version": parser.version, "events": len(parsed), "parse_errors": errors,
                     "field_accuracy": ok / total if total else 0.0, "fields_checked": total,
                     "wrong_by_field": dict(wrong), "events_per_second": len(parsed) / parse_s if parse_s else None}

    # 3. Timeline ordering: sort by parsed timestamp, then count every PAIR of events whose true times are
    #    in the right order (Kendall-style; ties count as correct). Stricter than checking neighbours only.
    def ordered_fraction(seq):
        n = len(seq)
        if n < 2:
            return 1.0
        good = sum(seq[i] <= seq[j] for i in range(n) for j in range(i + 1, n))
        return good / (n * (n - 1) / 2)

    by_parsed = sorted(parsed, key=lambda e: (e["timestamp_utc"], line_no(e["raw_record_reference"])))
    true_times = [s.truth[line_no(e["raw_record_reference"])]["timestamp_utc"] for e in by_parsed]
    file_order = [s.truth[n]["timestamp_utc"] for n in sorted(s.truth)]
    out["timeline"] = {"ordering": ordered_fraction(true_times), "raw_file_order": ordered_fraction(file_order)}

    # 4. Detection
    evs = [Ev(e["raw_record_reference"], as_utc(e["timestamp_utc"]), e.get("host"), e.get("user"), e["event_type"],
              e.get("severity"), e.get("source_ip"), e.get("process"), e.get("process_id"), e.get("file_path"),
              e["timestamp_confidence"], e.get("extra")) for e in parsed]
    params = AnalysisParams(anomaly_contamination=contamination)
    t0 = time.perf_counter()
    drafts, summary = analyze(evs, params)
    analyze_s = time.perf_counter() - t0
    malicious = {f"line:{n}" for n in s.malicious}
    all_ids = {e.event_id for e in evs}

    rule_hits = {eid for d in drafts if d.kind == "rule" for eid, role in d.events if role == "trigger"}
    anomaly_hits = {eid for d in drafts if d.kind == "anomaly" for eid, _ in d.events}
    combined = rule_hits | anomaly_hits

    def score(pred):
        return prf(len(pred & malicious), len(pred - malicious), len(malicious - pred))

    out["detection"] = {"rules": score(rule_hits), "anomaly_events": score(anomaly_hits), "combined": score(combined),
                        "benign_events": len(all_ids - malicious)}

    # 4b. Anomaly detection at its own unit: (host, user, hour) windows
    keys, groups, _ = build_windows(evs, params)
    win_truth = {k for k in keys if any(e.event_id in malicious for e in groups[k])}
    flagged = set()
    for d in drafts:
        if d.kind == "anomaly":
            w = d.explanation["window"]
            flagged.add((w["host"], w["user"], datetime.fromisoformat(w["start"])))
    # ranking view: does Isolation Forest put the attack windows at the top?
    ranking = {}
    if len(keys) >= params.anomaly_min_windows and win_truth:
        _, scores = score_windows(build_windows(evs, params)[2], params)
        order = [keys[i] for i in sorted(range(len(keys)), key=lambda i: -scores[i])]
        k = len(win_truth)
        ranking = {"top1_malicious": order[0] in win_truth,
                   "precision_at_k": len(set(order[:k]) & win_truth) / k,
                   "best_malicious_rank": min(order.index(w) for w in win_truth) + 1}
    out["anomaly_windows"] = {**prf(len(flagged & win_truth), len(flagged - win_truth), len(win_truth - flagged)),
                              "windows": len(keys), "malicious_windows": len(win_truth),
                              "status": summary["anomaly"]["status"], **ranking}

    # 4c. Findings: how many contain at least one malicious event (alert precision), per detector
    per_det = defaultdict(lambda: {"findings": 0, "with_malicious": 0})
    for d in drafts:
        hit = any(eid in malicious for eid, role in d.events if role != "context")
        per_det[d.detector]["findings"] += 1
        per_det[d.detector]["with_malicious"] += int(hit)
    out["findings"] = {"total": len(drafts), "by_detector": dict(per_det),
                       "expected_detectors_fired": sorted(set(s.expected_detectors) & set(per_det)),
                       "expected_detectors_missing": sorted(set(s.expected_detectors) - set(per_det))}

    # 5. Stage coverage and scenario reconstruction from the correlation chain
    stage_hit = {st["name"]: any(f"line:{n}" in combined for n in st["lines"]) for st in s.stages}
    chains = [d for d in drafts if d.kind == "correlation"]
    best = max(chains, key=lambda c: len({eid for eid, _ in c.events} & malicious), default=None)
    recon = {"chain_found": best is not None}
    if best:
        chain_ids = {eid for eid, _ in best.events}
        first_seen = {}
        ev_time = {e.event_id: e.ts for e in evs}
        for st in s.stages:
            times = [ev_time[f"line:{n}"] for n in st["lines"] if f"line:{n}" in chain_ids]
            if times:
                first_seen[st["name"]] = min(times)
        in_chain = [st["name"] for st in s.stages if st["name"] in first_seen]
        seq = [first_seen[n] for n in in_chain]
        recon.update({
            "stages_in_chain": len(in_chain), "stages_total": len(s.stages),
            "order_correct": all(a <= b for a, b in zip(seq, seq[1:])),
            "confidence": best.confidence, "members": len(best.members),
            "benign_events_in_chain": len(chain_ids - malicious), "malicious_events_in_chain": len(chain_ids & malicious),
        })
    out["stages"] = {"detected": sum(stage_hit.values()), "total": len(stage_hit), "by_stage": stage_hit}
    out["reconstruction"] = recon

    # 6. Traceability: every finding links to events, and every link points at the real source line
    lines = s.lines
    raw_by_id = {e["raw_record_reference"]: e["raw_record"] for e in parsed}
    traceable = 0
    for d in drafts:
        refs = [eid for eid, _ in d.events]
        if refs and all(0 < line_no(r) <= len(lines) and lines[line_no(r) - 1] == raw_by_id.get(r) for r in refs):
            traceable += 1
    out["traceability"] = traceable / len(drafts) if drafts else 1.0
    out["performance"] = {"parse_seconds": parse_s, "analyze_seconds": analyze_s}
    return out


# ---------------------------------------------------------------- aggregation & report

def mean_sd(values):
    values = [v for v in values if v is not None]
    if not values:
        return (None, None)
    return (statistics.mean(values), statistics.pstdev(values) if len(values) > 1 else 0.0)


def fmt(ms, pct=True):
    m, sd = ms
    if m is None:
        return "n/a"
    return f"{m * 100:.1f}% ± {sd * 100:.1f}" if pct else f"{m:.2f} ± {sd:.2f}"


def run(seeds: list[int], sweep: list[float]) -> dict:
    results = []
    with tempfile.TemporaryDirectory() as tmp:
        for name in SCENARIOS:
            for seed in seeds:
                results.append(evaluate(name, seed, Path(tmp)))
        sweep_rows = []
        for c in sweep:
            for name in SCENARIOS:
                f1s = [evaluate(name, seed, Path(tmp), contamination=c)["anomaly_windows"] for seed in seeds]
                sweep_rows.append({"contamination": c, "scenario": name,
                                   "precision": mean_sd([x["precision"] for x in f1s]),
                                   "recall": mean_sd([x["recall"] for x in f1s]),
                                   "f1": mean_sd([x["f1"] for x in f1s])})
    return {"generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"), "engine_version": ENGINE_VERSION,
            "seeds": seeds, "results": results, "contamination_sweep": sweep_rows}


def report(data: dict) -> str:
    R = data["results"]
    names = list(SCENARIOS)
    by = {n: [r for r in R if r["scenario"] == n] for n in names}
    seeds = data["seeds"]
    L = []
    L.append("# Log Scan: Evaluation Results\n")
    L.append(f"_Generated {data['generated_at']} by `python -m evaluation.run` · engine v{data['engine_version']} · "
             f"seeds {seeds[0]}–{seeds[-1]} ({len(seeds)} per scenario)._\n")
    L.append("All numbers come from **synthetic** data with known ground truth (PRD 5.1, 13). "
             "Values are mean ± standard deviation across seeds. Rerun the command to reproduce them exactly.\n")

    L.append("## Scenarios\n")
    L.append("| Scenario | Format | Lines | Malicious lines | Attack stages |\n|---|---|---|---|---|")
    for n in names:
        s = SCENARIOS[n](seeds[0])
        L.append(f"| **{s.title}** (`{n}`) | {by[n][0]['parser']['name']} | ~{len(s.lines)} | ~{len(s.malicious)} "
                 f"| {' → '.join(st['name'] for st in s.stages)} |")
    L.append("")

    def all_vals(key_fn):
        return mean_sd([key_fn(r) for r in R])

    integ = [r["integrity"]["unchanged_match"] and r["integrity"]["tamper_detected"] for r in R]
    rows = [
        ("Evidence integrity (hash unchanged after processing, 1-byte tamper detected)", "100%",
         sum(integ) / len(integ), TARGETS["integrity"]),
        ("Parser field-level correctness", "≥ 95%", all_vals(lambda r: r["parser"]["field_accuracy"])[0],
         TARGETS["parser_field_accuracy"]),
        ("Anomaly detection F1 (per host/user/hour window)", "≥ 0.80",
         all_vals(lambda r: r["anomaly_windows"]["f1"])[0], TARGETS["anomaly_window_f1"]),
        ("Timeline ordering (pairs of events in true order)", "≥ 95%",
         all_vals(lambda r: r["timeline"]["ordering"])[0], TARGETS["timeline_ordering"]),
        ("Traceability (findings linked to the exact source line)", "100%", all_vals(lambda r: r["traceability"])[0],
         TARGETS["traceability"]),
    ]
    L.append("## PRD targets (section 13)\n")
    L.append("| Metric | Target | Result (all scenarios) | Met? |\n|---|---|---|---|")
    for label, target, value, threshold in rows:
        shown = f"{value:.2f}" if "F1" in label else f"{value * 100:.1f}%"
        L.append(f"| {label} | {target} | {shown} | {'✅' if value >= threshold - 1e-9 else '❌'} |")
    rc = [r["reconstruction"] for r in R]
    full = sum(1 for x in rc if x.get("chain_found") and x["stages_in_chain"] == x["stages_total"] and x["order_correct"])
    L.append(f"| Scenario reconstruction (all stages in one chain, in order) | demonstrate both scenarios | "
             f"{full}/{len(rc)} runs | {'✅' if full == len(rc) else '⚠️'} |")
    L.append("")

    L.append("## Per scenario\n")
    L.append("| | " + " | ".join(f"`{n}`" for n in names) + " |\n|---|" + "---|" * len(names))

    def row(label, fn, pct=True):
        L.append(f"| {label} | " + " | ".join(fmt(mean_sd([fn(r) for r in by[n]]), pct) for n in names) + " |")

    row("Parser field accuracy", lambda r: r["parser"]["field_accuracy"])
    row("Timeline ordering after sorting", lambda r: r["timeline"]["ordering"])
    row("…same check on the raw file order (no sorting)", lambda r: r["timeline"]["raw_file_order"])
    row("**Rules**: precision (events)", lambda r: r["detection"]["rules"]["precision"])
    row("**Rules**: recall (events)", lambda r: r["detection"]["rules"]["recall"])
    row("**Rules**: F1 (events)", lambda r: r["detection"]["rules"]["f1"], pct=False)
    row("**Anomaly**: precision (windows)", lambda r: r["anomaly_windows"]["precision"])
    row("**Anomaly**: recall (windows)", lambda r: r["anomaly_windows"]["recall"])
    row("**Anomaly**: F1 (windows)", lambda r: r["anomaly_windows"]["f1"], pct=False)
    row("Anomaly ranking: top-scored window is malicious", lambda r: float(r["anomaly_windows"].get("top1_malicious", 0)))
    row("Anomaly ranking: precision@k (k = malicious windows)", lambda r: r["anomaly_windows"].get("precision_at_k"))
    row("Malicious windows / total windows", lambda r: r["anomaly_windows"]["malicious_windows"] / r["anomaly_windows"]["windows"])
    row("**Combined** (rules ∪ anomaly): precision (events)", lambda r: r["detection"]["combined"]["precision"])
    row("**Combined**: recall (events)", lambda r: r["detection"]["combined"]["recall"])
    row("**Combined**: F1 (events)", lambda r: r["detection"]["combined"]["f1"], pct=False)
    row("Attack stages detected", lambda r: r["stages"]["detected"] / r["stages"]["total"])
    row("Stages in the main correlation chain",
        lambda r: (r["reconstruction"].get("stages_in_chain", 0) / r["reconstruction"].get("stages_total", 1)))
    row("Benign events pulled into the main chain", lambda r: r["reconstruction"].get("benign_events_in_chain", 0), pct=False)
    row("Traceability", lambda r: r["traceability"])
    row("Parse speed (thousand events/s)", lambda r: r["parser"]["events_per_second"] / 1000, pct=False)
    row("Analysis time (s)", lambda r: r["performance"]["analyze_seconds"], pct=False)
    L.append("")
    L.append("_Timeline ordering_ is pairwise: of all pairs of events, the share whose true times are in the "
             "displayed order. ")
    L.append("_Events_: rules count the events that **triggered** a rule; anomaly counts every event inside a flagged "
             "window. _Windows_: a window is malicious if it contains at least one malicious event. Accuracy is not "
             "reported because the data is imbalanced (PRD 13).\n")

    L.append("## Findings per detector (seed-summed)\n")
    L.append("Alert precision = share of a detector's findings that contain at least one malicious event.\n")
    L.append("| Detector | " + " | ".join(f"`{n}` findings (alert precision)" for n in names) + " |\n|---|" + "---|" * len(names))
    dets = sorted({d for r in R for d in r["findings"]["by_detector"]})
    for d in dets:
        cells = []
        for n in names:
            f = sum(r["findings"]["by_detector"].get(d, {}).get("findings", 0) for r in by[n])
            m = sum(r["findings"]["by_detector"].get(d, {}).get("with_malicious", 0) for r in by[n])
            cells.append(f"{f} ({m / f * 100:.0f}%)" if f else "—")
        L.append(f"| `{d}` | " + " | ".join(cells) + " |")
    missing = {n: sorted({m for r in by[n] for m in r["findings"]["expected_detectors_missing"]}) for n in names}
    L.append("")
    L.append("Expected detectors that failed to fire in any run: " +
             ("none." if not any(missing.values()) else "; ".join(f"`{n}`: {', '.join(v)}" for n, v in missing.items() if v)))
    L.append("")

    L.append("## Anomaly detection: contamination sweep\n")
    L.append("`contamination` is the share of windows Isolation Forest is told to flag. "
             "Window-level F1 (mean ± sd over seeds):\n")
    L.append("| contamination | " + " | ".join(f"`{n}`" for n in names) + " |\n|---|" + "---|" * len(names))
    for c in sorted({x["contamination"] for x in data["contamination_sweep"]}):
        cells = []
        for n in names:
            x = next(y for y in data["contamination_sweep"] if y["contamination"] == c and y["scenario"] == n)
            cells.append(f"F1 {fmt(x['f1'], pct=False)} (P {fmt(x['precision'])}, R {fmt(x['recall'])})")
        L.append(f"| {c} | " + " | ".join(cells) + " |")
    L.append("")

    # auto-generated observations so the text always matches the numbers
    L.append("## Observations\n")
    obs = []
    an = mean_sd([r["anomaly_windows"]["f1"] for r in R])[0]
    top1 = mean_sd([float(r["anomaly_windows"].get("top1_malicious", 0)) for r in R])[0]
    pak = mean_sd([r["anomaly_windows"].get("precision_at_k") for r in R])[0]
    share = mean_sd([r["anomaly_windows"]["malicious_windows"] / r["anomaly_windows"]["windows"] for r in R])[0]
    if an < TARGETS["anomaly_window_f1"]:
        obs.append(f"**Anomaly detection misses the PRD target** (window F1 {an:.2f} vs 0.80). Only "
                   f"{share * 100:.1f}% of windows contain attack activity, but Isolation Forest flags a fixed share "
                   "(`contamination`, default 5%), so most flagged windows are benign (low precision); lowering it "
                   "to 2% raises F1 (see sweep) but the default was not tuned on this test data. As a **ranking "
                   f"signal** it does better: the top-scored window is malicious in {top1 * 100:.0f}% of runs and "
                   f"precision@k is {pak * 100:.0f}%. Conclusion: use it to prioritise review; the rules carry detection.")
    else:
        obs.append(f"Anomaly detection meets the PRD target (window F1 {an:.2f}).")
    rr = mean_sd([r["detection"]["rules"]["recall"] for r in R])[0]
    rp = mean_sd([r["detection"]["rules"]["precision"] for r in R])[0]
    obs.append(f"Rules reach {rp * 100:.0f}% event precision and {rr * 100:.0f}% event recall overall. Missed "
               "malicious events are mostly ones no rule targets on its own (e.g. session close, logoff, C2 DNS), "
               "which is why stage coverage and correlation are reported too.")
    off = [r["findings"]["by_detector"].get("off_hours_login") for r in R if r["findings"]["by_detector"].get("off_hours_login")]
    if off:
        tot = sum(o["findings"] for o in off)
        hit = sum(o["with_malicious"] for o in off)
        obs.append(f"`off_hours_login` is the noisiest rule: {tot - hit} of {tot} findings were benign overtime. "
                   "It is low severity by design and is the main candidate for dismissal during review.")
    worst = min(names, key=lambda n: mean_sd([r["timeline"]["raw_file_order"] for r in by[n]])[0])
    raw = mean_sd([r["timeline"]["raw_file_order"] for r in by[worst]])[0]
    obs.append(f"Windows exports are concatenated by channel, so in the raw `{worst}` file only {raw * 100:.0f}% "
               "of event pairs are in time order; after sorting by normalized UTC timestamp it is "
               f"{mean_sd([r['timeline']['ordering'] for r in R])[0] * 100:.1f}%. Sorting, not file order, "
               "builds the timeline.")
    ben = mean_sd([r["reconstruction"].get("benign_events_in_chain", 0) for r in R])[0]
    obs.append(f"Correlation chains pull in on average {ben:.1f} benign events through heuristic (same-host) links. "
               "These links are labelled `heuristic` and lower the chain's confidence, so a reviewer can spot them.")
    for o in obs:
        L.append(f"- {o}")
    L.append("")
    L.append("## Threats to validity\n")
    L.append("- **Synthetic data.** The generators and the rules were written by the same team, so rule recall is "
             "optimistic. Real logs are noisier, more varied and have gaps.\n"
             "- **Few attack instances.** Three scenarios × a handful of seeds is a functional benchmark, not a "
             "statistical one. Seeds vary timings and background noise, not attacker technique.\n"
             "- **Ground truth is per line.** A malicious line that no detector is meant to catch on its own "
             "(e.g. logoff) still counts as a miss for event-level recall.\n"
             "- **Parser accuracy is measured on supported formats only.** Unsupported or malformed formats are "
             "rejected (and counted as parse errors), not guessed.\n"
             "- **Timestamps.** Syslog has no year or timezone; the evaluation fixes the file date so the year is "
             "known. In real cases these timestamps stay `inferred`.")
    return "\n".join(L) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser(prog="python -m evaluation.run")
    ap.add_argument("--seeds", type=int, default=5, help="seeds per scenario (1..N)")
    ap.add_argument("--sweep", default="0.02,0.05,0.1", help="anomaly contamination values to compare")
    ap.add_argument("--out", default=str(Path(__file__).resolve().parents[2] / "docs" / "EVALUATION.md"))
    ap.add_argument("--json", default=str(Path(__file__).resolve().parent / "results.json"))
    args = ap.parse_args(argv)
    seeds = list(range(1, args.seeds + 1))
    data = run(seeds, [float(x) for x in args.sweep.split(",") if x])
    Path(args.json).write_text(json.dumps(data, indent=2, default=str))
    Path(args.out).write_text(report(data), encoding="utf-8")
    print(f"Wrote {args.out} and {args.json}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
