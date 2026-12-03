# Log Scan

AI-assisted log investigation and digital forensics platform.

- **Phase 1 (Foundations), done:** cases, evidence upload with SHA-256, EVTX/syslog parsing into a common event schema, search.
- **Phase 2 (Evidence and storage), done:** Alembic migrations, JWT login with roles, append-only audit trail, per-file processing history (provenance), background parsing.
- **Phase 3 (Analysis engine), done:** 8 detection rules, Isolation Forest anomaly scoring with per-feature explanations, correlation of findings into chains with confidence and basis, investigator review of findings.
- **Phase 4 (Dashboard), done:** React + Plotly web app: case overview with charts, evidence upload/verify/provenance, event search with filters, interactive timeline with finding overlays, findings review, audit trail, user admin.
- **Phase 5 (Reporting and evaluation), done:** PDF investigation report and CSV exports; synthetic **ransomware** and **insider-threat** scenarios (Windows JSON) next to the SSH one; evaluation harness measuring every PRD §13 metric → [docs/EVALUATION.md](docs/EVALUATION.md); one-command demo.

![Timeline zoomed to the brute-force incident](docs/screenshots/timeline.png)

## Quick start (Docker)

```bash
docker compose up --build -d
docker compose exec api python -m app.cli create-user --username admin --role admin
```

- **Dashboard:** http://localhost:8080
- **API docs:** http://localhost:8000/docs (click **Authorize** to log in)

**Demo data:** load the three synthetic investigations (SSH brute force, ransomware, insider USB) as analyzed cases:

```bash
docker compose exec api python -m app.cli seed-demo --owner admin
```

## Results at a glance

From [docs/EVALUATION.md](docs/EVALUATION.md) (3 scenarios × 5 seeds, reproducible with `python -m evaluation.run`):

| PRD §13 metric | Target | Result |
|---|---|---|
| Evidence integrity | 100% | ✅ 100% (incl. 1-byte tamper detection) |
| Parser field correctness | ≥ 95% | ✅ 100% |
| Timeline ordering | ≥ 95% | ✅ 100% (raw files: 79–95%) |
| Traceability | 100% | ✅ 100% |
| Scenario reconstruction | both scenarios | ✅ 15/15 runs, all stages in order |
| Anomaly detection F1 | ≥ 0.80 | ❌ 0.35. Isolation Forest ranks the attack window first in 100% of runs, but flags too many benign windows; rules carry detection |

A sample report generated from the ransomware demo: [docs/sample_report_ransomware.pdf](docs/sample_report_ransomware.pdf).

Screenshots: [timeline](docs/screenshots/timeline.png) · [correlated finding](docs/screenshots/correlation.png) · [event search](docs/screenshots/events.png)

## Dashboard development

```bash
# API running on :8000 (Docker or uvicorn), then:
cd frontend
npm install
npm run dev          # http://localhost:5173, live reload; /api is proxied to :8000
npm run build        # production build into frontend/dist
```

## Quick start (local Python)

```bash
docker compose up -d db                 # just Postgres
cd backend
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\Activate.ps1
pip install -r requirements.txt
cp ../.env.example .env                 # Windows: Copy-Item ..\.env.example .env
alembic upgrade head                    # create / update the tables
python -m app.cli create-user --username admin --role admin
python -m uvicorn app.main:app --reload
```

## Roles

| Role | Can do |
|---|---|
| `analyst` | Read cases, evidence, events, provenance; verify hashes |
| `investigator` | + create cases, upload evidence, read a case's audit trail |
| `admin` | + create/update users, read the full audit log |

There is no public sign-up. The first admin is created with the CLI; after that, admins create users through `POST /users`.

## API

| Method | Path | Min. role | Purpose |
|---|---|---|---|
| POST | `/auth/token` | — | Log in (form fields `username`, `password`) → JWT |
| GET | `/auth/me` | any | Current user |
| POST / GET | `/users` | admin | Create / list users |
| PATCH | `/users/{id}` | admin | Change role, deactivate, reset password |
| POST | `/cases` | investigator | Create a case |
| GET | `/cases`, `/cases/{id}` | analyst | List / get cases |
| POST | `/cases/{id}/evidence` | investigator | Upload (hashed, stored read-only); returns **202**, parsing runs in background |
| GET | `/evidence/{id}` | analyst | Poll status: `pending` → `processing` → `parsed` / `failed` |
| GET | `/evidence/{id}/history` | analyst | Provenance: uploaded → parse_started → parse_completed → verified |
| GET | `/evidence/{id}/verify` | analyst | Re-hash and compare (recorded in history + audit) |
| GET | `/cases/{id}/events` | analyst | Search: `start`, `end`, `host`, `user`, `event_type`, `severity`, `process`, `file_path`, `ip`, `q` |
| GET | `/events/{id}` | analyst | One event with its raw source record |
| GET | `/analysis/rules` | analyst | Rules, methods and default thresholds |
| POST | `/cases/{id}/analysis` | investigator | Run the engine (optional body: thresholds to change); returns **202** |
| GET | `/cases/{id}/analysis`, `/analysis/{run_id}` | analyst | Runs, status and summary |
| GET | `/cases/{id}/findings` | analyst | Findings of the latest run; filter `kind`, `severity`, `min_severity`, `detector`, `review_status`, `run_id` |
| GET | `/findings/{id}` | analyst | Explanation, linked source events (with role), correlation members |
| PATCH | `/findings/{id}/review` | investigator | `open` / `confirmed` / `dismissed` + note (audited) |
| GET | `/cases/{id}/summary` | analyst | Overview data: counts, histogram, top users/IPs/hosts, finding counts |
| GET | `/cases/{id}/timeline` | analyst | Compact events (up to 5000) + latest findings for plotting |
| GET | `/cases/{id}/report.pdf` | analyst | PDF investigation report (re-verifies hashes; `X-Report-SHA256` header, audited) |
| GET | `/cases/{id}/export/events.csv` | analyst | All events with source file + record reference |
| GET | `/cases/{id}/export/findings.csv` | analyst | Findings + review decisions + source records |
| GET | `/cases/{id}/audit` | investigator | Audit trail for one case |
| GET | `/audit` | admin | Full audit log; filter by `user_id`, `action`, `success`, `start`, `end` |

## Analysis engine (Phase 3)

| Stage | What it does |
|---|---|
| **Rules** | `brute_force`, `brute_force_success`, `sensitive_privileged_command`, `account_created`, `audit_log_cleared`, `service_installed`, `file_activity_burst`, `off_hours_login`, `usb_device_connected`, `suspicious_process_execution`, `removable_media_copy` |
| **Anomaly** | Isolation Forest over per-(host, user, hour) windows with 11 features; each finding lists the features furthest from the median. Skipped below 30 windows. |
| **Correlation** | Links findings that share a user or source IP (identifier) or the same host within 10 min (heuristic). Shared office/NAT IPs (3+ accounts) are ignored. Confidence: high / medium / low. |

Every finding links to its source events, says why it fired, and starts as `open` until an investigator confirms or dismisses it.

## Database migrations

```bash
alembic upgrade head                                 # apply pending migrations
alembic revision --autogenerate -m "what changed"    # after editing models.py
alembic downgrade -1                                 # undo the last one
```
Always review an autogenerated migration before committing it, and give foreign keys explicit names.

On Postgres, a database trigger makes `audit_log` append-only: any UPDATE or DELETE fails.

## Tests and evaluation

```bash
cd backend
pytest -q                        # 78 tests; SQLite; builds the schema through the real migrations
python -m evaluation.run         # regenerates docs/EVALUATION.md (~20 s)
```

## Layout

```
frontend/
  src/api.js, auth.jsx, useApi.js, format.js   API client, login state, data loading, UTC formatting
  src/components/    ui (badges, drawer, pager…), Plot (lazy Plotly), EventDetail, FindingDetail
  src/pages/         Login, Cases, CaseLayout, Overview, Events, Timeline, Findings, Audit, Users
  Dockerfile, nginx.conf   static build served by nginx, /api proxied to the API container
backend/
  alembic.ini, migrations/   schema migrations (0001 Phase 1, 0002 Phase 2, 0003 Phase 3)
  app/
    main.py            FastAPI app
    config.py          settings from env / .env
    auth.py            bcrypt, JWT, role checks
    cli.py             create-user command
    models.py          User, Case, Evidence, Event, ProcessingStep, AuditLog
    schemas.py         API request/response models
    storage.py         write-once evidence storage + SHA-256
    parsers/           evtx, winjson, syslog
    services/          ingest (background), audit, provenance
    synthetic/         scenario generators with ground truth (ssh, ransomware, insider)
    reports/           report data, PDF (ReportLab), CSV export
    analysis/          base, rules, anomaly, correlate, runner
    routers/           auth, cases, evidence, events, analysis, dashboard, reports, audit
  evaluation/        run.py: PRD 13 evaluation harness
samples/             synthetic data generator
```
