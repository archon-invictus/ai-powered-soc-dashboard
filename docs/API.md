# API reference

Eight routes on `http.server`. No authentication — bind to `127.0.0.1` unless you
have put something in front of it.

## `GET /`

The dashboard. One self-contained HTML document with inline CSS and JS.

## `GET /api/health`

```json
{"status": "ok", "events": 57}
```

## `GET /api/incidents`

| Query | Default | Meaning |
|---|---|---|
| `status` | all | `new`, `triaged`, `closed` |
| `limit` | 100 | 1–1000 |

```json
[
  {
    "id": 1,
    "key": "edr|203.0.113.5|T1110",
    "title": "Credential Access: Brute Force (12 events)",
    "severity": "HIGH",
    "risk": 87,
    "status": "new",
    "assignee": "",
    "created_at": 1796190845.9,
    "updated_at": 1796190845.9,
    "event_count": 12,
    "first_seen": 1796187245.9,
    "last_seen": 1796187740.9,
    "techniques": ["T1110"],
    "sources": ["edr"],
    "factors": [
      "severity HIGH +30",
      "tactic Credential Access +15",
      "critical asset dc-01 +15",
      "11 similar events +15",
      "source edr +9",
      "unusual event shape +2"
    ]
  }
]
```

Ordered by `risk` descending, then most recently active.

## `GET /api/events`

| Query | Default | Meaning |
|---|---|---|
| `limit` | 50 | 1–1000 |
| `min_severity` | `INFO` | `INFO`, `LOW`, `MEDIUM`, `HIGH`, `CRITICAL` |

Newest first.

## `GET /api/metrics`

```json
{
  "events": 57,
  "incidents": 10,
  "open_incidents": 10,
  "by_status": {"new": 10},
  "by_severity": {"INFO": 0, "LOW": 5, "MEDIUM": 2, "HIGH": 2, "CRITICAL": 1},
  "critical_and_high": 3,
  "open_risk": 497,
  "mttd_seconds": 2000.0,
  "mttr_seconds": 0.0,
  "top_techniques": [
    {"id": "T1048", "name": "Exfiltration Over Alternative Protocol",
     "tactic": "Exfiltration", "count": 2}
  ],
  "top_sources": [{"source": "suricata", "count": 4}]
}
```

`mttd_seconds` is ingestion latency (first event → incident created), not true
detection time. `mttr_seconds` averages only closed incidents; open ones
contribute nothing rather than counting as zero.

## `POST /api/ingest`

Accepts a JSON array, or `{"events": [...]}`.

```bash
curl -X POST http://127.0.0.1:8080/api/ingest \
  -H 'Content-Type: application/json' \
  -d '[{"type":"port_scan","severity":"medium","src_ip":"198.51.100.9"}]'
```

`201`:

```json
{"events": 1, "incidents": 1, "incident_ids": [11]}
```

| Status | Meaning |
|---|---|
| `400` | body is not JSON, or contains no events |
| `422` | a record could not be normalised (e.g. unparseable timestamp) |

Both generic and Suricata `eve.json` records are accepted in the same array.

## `POST /api/incidents/{id}/status`

```bash
curl -X POST http://127.0.0.1:8080/api/incidents/1/status \
  -H 'Content-Type: application/json' \
  -d '{"status": "triaged", "assignee": "analyst-1"}'
```

Returns the updated incident. `404` if the id does not exist. An unrecognised
status falls back to `new` rather than failing — the field is validated, not
trusted.

## `HEAD`

Every `GET` route also answers `HEAD`, for health checks.

## Errors

All errors are JSON:

```json
{"error": "no route for /nope"}
```
