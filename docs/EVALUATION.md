# Log Scan: Evaluation Results

_Generated 2026-12-03T14:08:25+00:00 by `python -m evaluation.run` · engine v1.0.0 · seeds 1–5 (5 per scenario)._

All numbers come from **synthetic** data with known ground truth (PRD 5.1, 13). Values are mean ± standard deviation across seeds. Rerun the command to reproduce them exactly.

## Scenarios

| Scenario | Format | Lines | Malicious lines | Attack stages |
|---|---|---|---|---|
| **SSH brute force on web01** (`ssh_bruteforce`) | syslog | ~232 | ~31 | brute_force → initial_access → credential_access → persistence → device → exit |
| **Ransomware on WS-FIN-03** (`ransomware`) | winjson | ~825 | ~311 | initial_access → execution → command_and_control → payload → persistence → defense_evasion → impact → anti_forensics |
| **Payroll files copied to USB on WS-HR-03** (`insider_usb`) | winjson | ~663 | ~95 | after_hours_logon → collection → device → exfiltration → exit |

## PRD targets (section 13)

| Metric | Target | Result (all scenarios) | Met? |
|---|---|---|---|
| Evidence integrity (hash unchanged after processing, 1-byte tamper detected) | 100% | 100.0% | ✅ |
| Parser field-level correctness | ≥ 95% | 100.0% | ✅ |
| Anomaly detection F1 (per host/user/hour window) | ≥ 0.80 | 0.35 | ❌ |
| Timeline ordering (pairs of events in true order) | ≥ 95% | 100.0% | ✅ |
| Traceability (findings linked to the exact source line) | 100% | 100.0% | ✅ |
| Scenario reconstruction (all stages in one chain, in order) | demonstrate both scenarios | 15/15 runs | ✅ |

## Per scenario

| | `ssh_bruteforce` | `ransomware` | `insider_usb` |
|---|---|---|---|
| Parser field accuracy | 100.0% ± 0.0 | 100.0% ± 0.0 | 100.0% ± 0.0 |
| Timeline ordering after sorting | 100.0% ± 0.0 | 100.0% ± 0.0 | 100.0% ± 0.0 |
| …same check on the raw file order (no sorting) | 88.7% ± 0.6 | 94.5% ± 0.6 | 79.4% ± 0.5 |
| **Rules**: precision (events) | 59.9% ± 1.3 | 98.1% ± 0.9 | 93.9% ± 3.7 |
| **Rules**: recall (events) | 93.5% ± 0.0 | 50.5% ± 0.0 | 50.5% ± 0.0 |
| **Rules**: F1 (events) | 0.73 ± 0.01 | 0.67 ± 0.00 | 0.66 ± 0.01 |
| **Anomaly**: precision (windows) | 50.0% ± 0.0 | 10.0% ± 0.0 | 18.0% ± 4.0 |
| **Anomaly**: recall (windows) | 66.7% ± 0.0 | 50.0% ± 0.0 | 90.0% ± 20.0 |
| **Anomaly**: F1 (windows) | 0.57 ± 0.00 | 0.17 ± 0.00 | 0.30 ± 0.07 |
| Anomaly ranking: top-scored window is malicious | 100.0% ± 0.0 | 100.0% ± 0.0 | 100.0% ± 0.0 |
| Anomaly ranking: precision@k (k = malicious windows) | 66.7% ± 0.0 | 50.0% ± 0.0 | 70.0% ± 24.5 |
| Malicious windows / total windows | 4.3% ± 0.2 | 1.0% ± 0.0 | 1.0% ± 0.0 |
| **Combined** (rules ∪ anomaly): precision (events) | 50.5% ± 0.8 | 88.3% ± 1.1 | 66.0% ± 2.2 |
| **Combined**: recall (events) | 100.0% ± 0.0 | 100.0% ± 0.0 | 100.0% ± 0.0 |
| **Combined**: F1 (events) | 0.67 ± 0.01 | 0.94 ± 0.01 | 0.79 ± 0.02 |
| Attack stages detected | 100.0% ± 0.0 | 100.0% ± 0.0 | 100.0% ± 0.0 |
| Stages in the main correlation chain | 100.0% ± 0.0 | 100.0% ± 0.0 | 100.0% ± 0.0 |
| Benign events pulled into the main chain | 7.40 ± 4.08 | 5.60 ± 2.24 | 0.60 ± 1.20 |
| Traceability | 100.0% ± 0.0 | 100.0% ± 0.0 | 100.0% ± 0.0 |
| Parse speed (thousand events/s) | 19.99 ± 4.54 | 16.61 ± 5.30 | 11.91 ± 2.92 |
| Analysis time (s) | 0.51 ± 0.14 | 1.18 ± 0.38 | 1.33 ± 0.07 |

_Timeline ordering_ is pairwise: of all pairs of events, the share whose true times are in the displayed order. 
_Events_: rules count the events that **triggered** a rule; anomaly counts every event inside a flagged window. _Windows_: a window is malicious if it contains at least one malicious event. Accuracy is not reported because the data is imbalanced (PRD 13).

## Findings per detector (seed-summed)

Alert precision = share of a detector's findings that contain at least one malicious event.

| Detector | `ssh_bruteforce` findings (alert precision) | `ransomware` findings (alert precision) | `insider_usb` findings (alert precision) |
|---|---|---|---|
| `account_created` | 5 (100%) | — | — |
| `audit_log_cleared` | — | 5 (100%) | — |
| `brute_force` | 5 (100%) | — | — |
| `brute_force_success` | 5 (100%) | — | — |
| `correlator` | 8 (62%) | 21 (24%) | 10 (50%) |
| `file_activity_burst` | — | 5 (100%) | — |
| `isolation_forest` | 20 (50%) | 50 (10%) | 50 (18%) |
| `off_hours_login` | 35 (14%) | 15 (0%) | 15 (33%) |
| `removable_media_copy` | — | — | 5 (100%) |
| `sensitive_privileged_command` | 5 (100%) | — | — |
| `service_installed` | — | 5 (100%) | — |
| `suspicious_process_execution` | — | 20 (100%) | — |
| `usb_device_connected` | 5 (100%) | — | 10 (50%) |

Expected detectors that failed to fire in any run: none.

## Anomaly detection: contamination sweep

`contamination` is the share of windows Isolation Forest is told to flag. Window-level F1 (mean ± sd over seeds):

| contamination | `ssh_bruteforce` | `ransomware` | `insider_usb` |
|---|---|---|---|
| 0.02 | F1 0.80 ± 0.00 (P 100.0% ± 0.0, R 66.7% ± 0.0) | F1 0.35 ± 0.03 (P 26.7% ± 3.3, R 50.0% ± 0.0) | F1 0.53 ± 0.16 (P 40.0% ± 12.2, R 80.0% ± 24.5) |
| 0.05 | F1 0.57 ± 0.00 (P 50.0% ± 0.0, R 66.7% ± 0.0) | F1 0.17 ± 0.00 (P 10.0% ± 0.0, R 50.0% ± 0.0) | F1 0.30 ± 0.07 (P 18.0% ± 4.0, R 90.0% ± 20.0) |
| 0.1 | F1 0.39 ± 0.03 (P 28.1% ± 3.1, R 66.7% ± 0.0) | F1 0.09 ± 0.00 (P 5.2% ± 0.2, R 50.0% ± 0.0) | F1 0.18 ± 0.00 (P 10.0% ± 0.0, R 100.0% ± 0.0) |

## Observations

- **Anomaly detection misses the PRD target** (window F1 0.35 vs 0.80). Only 2.1% of windows contain attack activity, but Isolation Forest flags a fixed share (`contamination`, default 5%), so most flagged windows are benign (low precision); lowering it to 2% raises F1 (see sweep) but the default was not tuned on this test data. As a **ranking signal** it does better: the top-scored window is malicious in 100% of runs and precision@k is 62%. Conclusion: use it to prioritise review; the rules carry detection.
- Rules reach 84% event precision and 65% event recall overall. Missed malicious events are mostly ones no rule targets on its own (e.g. session close, logoff, C2 DNS), which is why stage coverage and correlation are reported too.
- `off_hours_login` is the noisiest rule: 55 of 65 findings were benign overtime. It is low severity by design and is the main candidate for dismissal during review.
- Windows exports are concatenated by channel, so in the raw `insider_usb` file only 79% of event pairs are in time order; after sorting by normalized UTC timestamp it is 100.0%. Sorting, not file order, builds the timeline.
- Correlation chains pull in on average 4.5 benign events through heuristic (same-host) links. These links are labelled `heuristic` and lower the chain's confidence, so a reviewer can spot them.

## Threats to validity

- **Synthetic data.** The generators and the rules were written by the same team, so rule recall is optimistic. Real logs are noisier, more varied and have gaps.
- **Few attack instances.** Three scenarios × a handful of seeds is a functional benchmark, not a statistical one. Seeds vary timings and background noise, not attacker technique.
- **Ground truth is per line.** A malicious line that no detector is meant to catch on its own (e.g. logoff) still counts as a miss for event-level recall.
- **Parser accuracy is measured on supported formats only.** Unsupported or malformed formats are rejected (and counted as parse errors), not guessed.
- **Timestamps.** Syslog has no year or timezone; the evaluation fixes the file date so the year is known. In real cases these timestamps stay `inferred`.
