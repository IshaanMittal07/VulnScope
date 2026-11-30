# VulnScope — Remediation Tracking and SIEM Export

Two features that extend the pipeline into security-operations work: tracking each vulnerability
from discovery until a re-scan confirms the fix, and streaming VulnScope's findings and security
events into a SIEM (Splunk) for investigation, alerting, and incident-response runbooks.

Put this file at `docs/REMEDIATION_AND_SIEM_PLAN.md`. It follows the same format as
`docs/IMPLEMENTATION_GUIDE.md`: one phase per Claude Code session, plan before code, review every
diff, commit after each phase.

**Order:** Phase R needs Phase 6 (normalized, fingerprinted findings) to be finished. Phase S
needs Phase R. Both fit before Phase 12 (Reports) and Phase 13 (Frontend), which then show the
new data.

**Constraints from CLAUDE.md still apply:** everything free, ports bound to `127.0.0.1`, no
exploit code, authorization first, every new behaviour covered by tests, `make lint` clean.

---

## Phase R — Vulnerability remediation tracking

**Goal:** Every finding becomes a tracked vulnerability on its target with a lifecycle, an owner,
a due date, and a full history. A later scan of the same target confirms fixes automatically, and
an issue that comes back is reopened, not created again as a new issue.

### Design

**Lifecycle (`RemediationStatus` enum):**

| Status | Meaning | How it is reached |
|---|---|---|
| `open` | Detected, nobody has started on it | First detection |
| `in_remediation` | Someone owns it and is fixing it | User sets it via the API |
| `fixed_pending_verification` | Owner says it's fixed; waiting for a re-scan | User sets it |
| `verified_fixed` | A later scan confirmed it is gone | **Only** the pipeline sets this |
| `reopened` | It was verified fixed, then detected again | **Only** the pipeline sets this |
| `accepted_risk` | Won't fix, with a written reason | User sets it; note required |
| `false_positive` | Not a real issue, with a written reason | User sets it; note required |

Allowed transitions live in one table in code (like `workers/pipeline.py` does for scan states), and
anything else is rejected with 409. Users can never set `verified_fixed` or `reopened` by hand:
only scan evidence can.

**New tables (one Alembic migration):**
- `tracked_vulnerabilities`: `target_id`, `fingerprint` (unique together), `title`, `severity`,
  `affected_asset`, `cve_ids`, `status`, `owner` (free text; the app has no user accounts),
  `first_seen_scan_id`, `last_seen_scan_id`, `first_seen_at`, `last_seen_at`, `due_at`,
  `resolved_at`, `times_reopened`.
- `remediation_events`: an append-only history log of `vulnerability_id`, `from_status`,
  `to_status`, `actor` (`"pipeline"` or the owner text), `note`, `scan_id` (when a scan caused it),
  and `created_at`. Nothing ever updates or deletes these rows.
- Add `tracked_vulnerability_id` to `findings` so each per-scan finding links to its long-lived
  record.

**Due dates (SLA):** set from severity when the vulnerability is first opened or reopened. Defaults:
critical 7 days, high 30, medium 90, low 180, info none. Make them configurable in `config.py`.

**Reconciliation** (a new `remediation/tracker.py`, run at the end of the analysis stage in the same
transaction):
1. For each finding in this scan, find the tracked vulnerability with the same
   `(target_id, fingerprint)`, or create one in `open`. Update `last_seen_*`. If it was
   `verified_fixed`, move it to `reopened`, increase `times_reopened`, and reset `due_at`.
2. For each tracked vulnerability on this target that is still active (`open`, `in_remediation`,
   `fixed_pending_verification`, `reopened`) and was **not** found in this scan: move it to
   `verified_fixed` **only if every scanner that originally reported it succeeded in this scan.**
   A scanner that failed or timed out proves nothing, so the vulnerability stays as it is. This rule
   is the heart of the feature: test it thoroughly.
3. Log every status change as a `remediation_event` with `actor="pipeline"` and the `scan_id`.

The fingerprint must be stable across scans: built only from what identifies the issue (scanner
template/check ID, normalized asset, CVE), never from timestamps or scan IDs. Check what Phase 6
built and fix it if needed.

**API (`api/vulnerabilities.py`):**
- `GET /targets/{id}/vulnerabilities?status=&severity=&overdue=true`: sorted by severity, then due date
- `GET /vulnerabilities/{id}`: includes the full event history and the list of scans that found it
- `PATCH /vulnerabilities/{id}`: `{status, owner, note}`; validates the transition; requires a note
  for `accepted_risk` and `false_positive`
- `GET /targets/{id}/remediation-metrics`: open counts by severity, overdue count, mean time to
  remediate (`first_seen_at` → `resolved_at` for verified fixes), reopen rate

### Prompt
> Phase R. Read docs/REMEDIATION_AND_SIEM_PLAN.md, section "Phase R", and the existing models,
> pipeline, and analysis code first. Implement vulnerability remediation tracking exactly as
> designed there: the RemediationStatus enum with a single allowed-transitions table, the
> tracked_vulnerabilities and append-only remediation_events tables (one migration), the
> tracked_vulnerability_id link on findings, severity-based due dates from config, the
> reconciliation step at the end of the analysis stage, and the four API endpoints. A vulnerability
> may only become verified_fixed when every scanner that originally reported it succeeded in the
> new scan. Check that finding fingerprints are stable across scans. Tests must cover: every
> allowed and rejected transition, first detection, re-detection, verified fix, the
> failed-scanner case (must NOT verify), reopen after fix, accepted_risk without a note (rejected),
> due-date calculation, overdue filtering, and the metrics. Propose the plan before writing code.

**Done when:**
1. Scan Juice Shop: vulnerabilities appear as `open` with due dates.
2. Mark one `fixed_pending_verification`, then scan again. It stays active, because Juice Shop is
   still vulnerable.
3. Simulate a fix: in a test, or by turning off the relevant DVWA setting. The next scan marks it
   `verified_fixed`, and its history shows every step.
4. Make a scanner fail on purpose: nothing is marked fixed.
5. `make test` and `make lint` pass.

**Commit:** `feat: add vulnerability remediation tracking`

---

## Phase S — SIEM export (Splunk)

**Goal:** VulnScope sends structured security events to a SIEM, reliably, without leaking secrets.
You can then investigate findings in Splunk, alert on them, and follow written runbooks.

### Design

**Events** (one JSON object each, with consistent field names):

| Event | When | Why a SOC cares |
|---|---|---|
| `vulnscope.finding.detected` | Each finding in a completed scan | Asset exposure |
| `vulnscope.vulnerability.status_changed` | Every remediation event | Remediation audit trail |
| `vulnscope.vulnerability.reopened` | A fixed issue came back | Regression, possible incident |
| `vulnscope.vulnerability.overdue` | Daily check finds a vulnerability past its due date | SLA breach |
| `vulnscope.scan.completed` / `.failed` | End of a pipeline run | Coverage gaps |
| `vulnscope.verification.passed` / `.failed` | Ownership checks | Audit of who proved what |
| `vulnscope.scan.refused` | `POST /scans` answered 403 | Repeated refusals can mean someone is trying to scan systems they don't own |

Common fields on every event: `@timestamp`, `event.action`, `event.severity`, `target.id`,
`target.host`, `vulnscope.scan_id`, `vulnerability.id`, `vulnerability.cve`, `vulnerability.status`,
`source.ip` (the API caller, for refusal and verification events). Follow Elastic Common Schema
(ECS) naming where it fits.

**Never sent:** verification tokens, database URLs, API keys, or raw HTTP bodies. Cap `evidence` at
2 KB. Add a test that fails if a token value ever shows up in an exported event.

**Delivery: transactional outbox.** Events go into a `siem_outbox` table **in the same database
transaction** as the change that caused them, so an event is never lost and never sent for a change
that rolled back. A separate RQ job (`deliver_siem_events`) sends pending rows in batches and marks
them sent. On failure it retries with exponential backoff, and after N attempts it marks the row
`dead` and logs it. SIEM downtime must never slow down or fail a scan.

**Exporters (`app/integrations/siem/`)**, picked by config, more than one allowed:
- `jsonl`: appends to a file on a mounted volume (always available; also what the tests use)
- `splunk_hec`: Splunk HTTP Event Collector over HTTPS. Settings `SIEM_HEC_URL` and
  `SIEM_HEC_TOKEN` come from `.env`; certificate verification is on by default (a self-signed lab
  certificate is allowed only through an explicit CA-bundle setting, never by turning verification
  off); there is a timeout; the response is checked.
- A small `SiemExporter` protocol, so Wazuh or Elastic can be added later.

**Lab SIEM:** a `siem` profile in a new `docker-compose.siem.yml` running the official Splunk image,
pinned by digest, with the free license, HEC enabled, and the web UI bound to `127.0.0.1:8001`.
Add `make siem` (start it) and `make siem-down`. Check the image's current documentation for the
license-acceptance environment variables and set them in `.env.example`, not hard-coded. Note in the
README that Splunk needs about 4 GB of RAM.

**Daily overdue check:** an RQ scheduled job (or a `make` target, if scheduling is too much) that
emits `vulnerability.overdue` once per vulnerability per day.

### Prompt
> Phase S. Read docs/REMEDIATION_AND_SIEM_PLAN.md, section "Phase S", and the Phase R code first.
> Implement SIEM export as designed: the event catalogue with ECS-style field names, a siem_outbox
> table written in the same transaction as the change that caused each event, a
> deliver_siem_events RQ job with batching, exponential backoff, and dead-lettering, a
> SiemExporter protocol with jsonl and splunk_hec exporters (TLS verification on, timeouts,
> secrets from .env only), the daily overdue check, and docker-compose.siem.yml with a pinned
> Splunk image, the free license, HEC, and the UI on 127.0.0.1:8001, plus make siem / siem-down.
> Emit scan.refused from POST /scans on 403, including the caller's IP. Tests must cover: outbox
> rows written and rolled back together with their transaction, delivery success, retry then
> success, dead-lettering, Splunk HEC mocked (never call a real server in tests), redaction (no
> token ever exported), and that a SIEM outage does not affect a scan. Propose the plan before
> writing code.

**Done when:**
1. `make siem && make lab`, then a Juice Shop scan: events show up in Splunk under
   `index=vulnscope`.
2. Stop Splunk, run a scan (it still completes), start Splunk: the queued events arrive.
3. `grep` the JSONL export for a verification token: nothing.
4. `make test` and `make lint` pass.

**Commit:** `feat: export security events to SIEM via outbox`

---

## Phase S2 — Detections, dashboard, and runbooks (you do this, Claude helps)

This phase is the part you will talk about in interviews, so **do the investigations yourself**.

1. **Saved searches / alerts in Splunk** (export them to `siem/splunk/savedsearches.conf` in the
   repo):
   - New critical or high finding on any target
   - Vulnerability reopened (regression)
   - Overdue vulnerabilities by owner
   - 5+ `scan.refused` events from one `source.ip` within 10 minutes (possible abuse)
   - Scanner failures that left a target unverified (coverage gap)
2. **Dashboard:** open vulnerabilities by severity, mean time to remediate, overdue count, reopen
   rate, and findings over time. Export it to `siem/splunk/dashboard.xml`.
3. **Runbooks in `docs/runbooks/`**, one per alert, each with: trigger, severity, the first
   5 minutes, how to investigate (the exact SPL searches), how to contain and fix, when to escalate,
   how to close (including the re-scan that verifies the fix), and a lessons-learned template.
4. **Run two real investigations** against the lab and write them up in `docs/investigations/`:
   for example, a reopened Juice Shop vulnerability, and a burst of refused scans you trigger
   yourself. Include the timeline, the searches you ran, what you concluded, and how the
   vulnerability was tracked through to closure.

**Done when:** each alert fires against the lab, each runbook has been followed once, and both
investigation write-ups exist.

**Commit:** `docs: add SIEM detections, dashboard, runbooks, and investigations`

---

## Updates to later phases

- **Phase 12 (Reports):** add a remediation section with each vulnerability's status, owner, due date
  and history, plus the metrics.
- **Phase 13 (Frontend):** add a Vulnerabilities page (filter by status/severity/overdue, change
  status with a note, view history) and a metrics panel.
- **Phase 14 (Benchmarks):** also record mean time to remediate, how many fixes re-scans verified,
  reopen count, and how many SIEM events were delivered and how many failed.

## Resume metrics to collect afterwards

- Number of vulnerabilities tracked from detection to a verified fix, and mean time to remediate
- Number of SIEM detections built, and how many fired correctly against the lab
- Number of runbooks written and investigations completed
- Event delivery reliability (for example, "0 events lost across N SIEM outages")
