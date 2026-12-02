# ai-powered-soc-dashboard

**AI-assisted security operations dashboard — ingest alerts, correlate them into incidents, and
triage with an explainable risk score.**

```bash
pip install ai-powered-soc-dashboard
socdash seed          # load demo data
socdash serve         # http://127.0.0.1:8080
```

Zero dependencies. SQLite and `http.server` are in the standard library, so the whole dashboard —
API, storage and UI — runs from one `pip install` and one process.

---

## What it does

A SOC does not suffer from too few alerts. It suffers from 4,000 alerts that are 40 things.

| Stage | What happens |
|---|---|
| **Ingest** | Alerts from Suricata, an EDR, Zeek or anything else are normalised into one `Event` shape |
| **Map** | Each event is mapped to a MITRE ATT&CK technique and tactic |
| **Score** | A 0–100 risk score built from named factors — every point is explained in the UI |
| **Correlate** | Events sharing an actor and technique are grouped into one incident, split when activity goes quiet |
| **Triage** | The queue is ordered by risk; incidents are triaged and closed from the dashboard |

---

## On the word "AI"

Same position as the rest of this portfolio: the model is real, small, and subordinate.

- **Risk scoring is explainable arithmetic.** Severity, tactic, asset criticality, repetition,
  source reliability and an anomaly factor — each with a weight, each shown under the incident.
  An analyst can disagree with the number, which is the point.
- **The one model is an Isolation Forest** over event *shape* (hour of day, severity, presence of a
  destination, whether a technique mapped). It contributes **at most 5 of 100 points**, so it
  nudges ordering and never decides a verdict.
- **No LLM.** A dashboard that needs an API key to render is a worse dashboard.

---

## Dashboard

```
┌────────────────────────────────────────────────────────────────────────────┐
│ ● SOC Dashboard    live · updated 09:54:16                      [Refresh]  │
├────────────────────────────────────────────────────────────────────────────┤
│  OPEN INCIDENTS   CRITICAL + HIGH   EVENTS INGESTED   MTTR                 │
│       10                3                 57           —                   │
├────────────────────────────────────────────────────────────────────────────┤
│  OPEN INCIDENTS BY SEVERITY        TOP ATT&CK TECHNIQUES                   │
│  CRITICAL ██ 1                     T1048 ███████████████ 2                 │
│  HIGH     ████ 2                   T1110 ████████ 1                        │
│  MEDIUM   ████ 2                   T1046 ████████ 1                        │
│  LOW      ██████████ 5             T1566 ████████ 1                        │
├────────────────────────────────────────────────────────────────────────────┤
│ RISK  SEV       INCIDENT                              TECHNIQUE    STATUS  │
│  87   HIGH      Credential Access: Brute Force (12)   T1110        new     │
│                 severity HIGH +30 · tactic Credential Access +15           │
│                 critical asset dc-01 +15 · 11 similar events +15           │
│  82   CRITICAL  Exfiltration Over Alternative Protocol T1048       new     │
│  74   HIGH      Exfiltration Over Alternative Protocol T1048       new     │
│  54   MEDIUM    Discovery: Network Service Discovery   T1046       new     │
└────────────────────────────────────────────────────────────────────────────┘
```

The risk factors are rendered **under each incident**, so the number is never a black box. The page
polls the API every five seconds and the Triage / Close buttons write back — it is a working tool,
not a screenshot.

---

## Try it

```bash
socdash seed
socdash serve
```

```
seeded 57 events into 10 incidents (soc.db)

events        : 57
incidents     : 10  (open: 10)
critical+high : 3
open risk     : 497
top techniques:
  T1048        Exfiltration Over Alternative Protocol   2
  T1110        Brute Force                              1
  T1046        Network Service Discovery                1
  T1566        Phishing                                 1
```

Then open http://127.0.0.1:8080/.

---

## Usage

```bash
socdash [--db soc.db] <command>

serve [--host H] [--port P] [--verbose]   start the dashboard and API
ingest <file> [--window N]                ingest a JSON array or JSONL file
seed                                      load demo data
stats [--format json|text]                print metrics
```

### Ingesting your own alerts

Generic shape:

```json
{"timestamp": "2026-12-01T14:30:00Z", "source": "edr", "type": "failed_login",
 "severity": "high", "src_ip": "203.0.113.5", "host": "dc-01", "user": "svc_backup"}
```

Suricata `eve.json` is understood as-is — `event_type`, `alert.signature` and the numeric severity
are mapped automatically.

```bash
socdash ingest eve.json
```

Or push over HTTP:

```bash
curl -X POST http://127.0.0.1:8080/api/ingest \
  -H 'Content-Type: application/json' \
  -d '[{"type":"port_scan","severity":"medium","src_ip":"198.51.100.9"}]'
```

---

## Architecture

```
normalize.py   source dialect → Event (generic, Suricata)
attack.py      Event → ATT&CK technique and tactic
scoring.py     Event → 0-100 risk, with factors (Isolation Forest inside)
correlate.py   Events → IncidentDraft (grouped by actor + technique, split by gap)
store.py       SQLite: events, incidents, incident_events
pipeline.py    normalize → score → correlate → store, shared by CLI and API
metrics.py     MTTD, MTTR, severity mix, technique ranking
server.py      http.server: 8 routes, JSON API + dashboard
ui.py          one self-contained HTML page
```

`pipeline.py` exists so the CLI and the HTTP API cannot disagree about how events become
incidents. Two entry points with two implementations is how dashboards start lying.

## Design notes

**Correlation splits on a time gap.** A brute-force campaign last night and the same source
reappearing today are two incidents, not one that never closes.

**Unmapped alerts stay unmapped.** A confidently wrong ATT&CK technique is worse than none, so
`map_technique` returns `None` rather than guessing.

**Technique matching normalises separators.** `port_scan` never matches the keyword `port scan`
without it — and underscore-separated event types are the common case in a real feed.

**The store is SQLite, deliberately.** One file, no server, no dependency. A multi-tenant SOC
platform needs Postgres; pretending this is one would be worse than being honest about scope.

## Limitations

- **Single node, single analyst.** No auth, no RBAC, no multi-tenancy. Do not expose it to a
  network you do not control — there is no login.
- **Correlation is per-batch.** Incidents are formed from the events in one ingest call; a second
  ingest of the same campaign creates a second incident rather than merging.
- **MTTD is ingestion latency**, not true detection time — it measures first-event to
  incident-created, because the source's own detection timestamp is not in the feed.
- **The anomaly model fits per batch.** "Unusual compared to what just arrived" is a weak claim;
  historical baselining is not implemented.
- **No deduplication of identical alerts.** Ten identical failures become one incident with
  `event_count: 10`, which is intended, but nothing suppresses a replay of the same feed.

## Roadmap

- [ ] Authentication and RBAC
- [ ] Merge new events into open incidents instead of always creating new ones
- [ ] Historical baselining for the anomaly factor
- [ ] Alert deduplication and suppression rules
- [ ] Webhook / Slack notification on new CRITICAL incidents

## Development

```bash
python3 -m venv .venv
./.venv/bin/pip install -e ".[dev]"
./.venv/bin/pytest -q      # 76 tests, no network, no external services
./.venv/bin/ruff check src tests
```

## License

MIT — see [LICENSE](LICENSE).
