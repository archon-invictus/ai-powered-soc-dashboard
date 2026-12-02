"""Demo data.

Generates a small, realistic-looking set of alerts so the dashboard has something
to show on first run. Deterministic given a base timestamp, so tests can assert on
it.
"""

from __future__ import annotations

import time
from typing import Any

__all__ = ["demo_records", "seed_store"]


def demo_records(base_ts: float | None = None) -> list[dict[str, Any]]:
    """A brute force, a scan, a DNS tunnel, an exfiltration and some noise."""
    base = base_ts if base_ts is not None else time.time() - 3600

    records: list[dict[str, Any]] = []

    # 1. Credential attack against a domain controller.
    for index in range(12):
        records.append(
            {
                "timestamp": base + index * 45,
                "source": "edr",
                "type": "failed_login",
                "severity": "high",
                "signature": "Failed login for svc_backup",
                "src_ip": "203.0.113.5",
                "dst_ip": "10.0.0.10",
                "host": "dc-01",
                "user": "svc_backup",
            }
        )

    # 2. Service discovery sweep.
    for index in range(30):
        records.append(
            {
                "timestamp": base + 600 + index * 2,
                "source": "suricata",
                "type": "port_scan",
                "severity": "medium",
                "signature": "ET SCAN potential port sweep",
                "src_ip": "198.51.100.9",
                "dst_ip": f"10.0.1.{1 + index % 6}",
                "host": "web-02",
            }
        )

    # 3. DNS tunnelling from a workstation.
    for index in range(8):
        records.append(
            {
                "timestamp": base + 900 + index * 30,
                "source": "zeek",
                "type": "dns_tunnel",
                "severity": "high",
                "signature": "High-entropy DNS labels to exfil.evil.test",
                "src_ip": "10.0.0.42",
                "dst_ip": "8.8.8.8",
                "host": "ws-1042",
            }
        )

    # 4. Large outbound transfer from a database host.
    records.append(
        {
            "timestamp": base + 1500,
            "source": "suricata",
            "type": "data_exfiltration",
            "severity": "critical",
            "signature": "Large outbound transfer to unknown host",
            "src_ip": "10.0.0.20",
            "dst_ip": "192.0.2.50",
            "host": "db-prod-01",
        }
    )

    # 5. Phishing, plus routine low-severity noise so the queue is not all alarms.
    records.append(
        {
            "timestamp": base + 1800,
            "source": "cloudtrail",
            "type": "phishing_click",
            "severity": "medium",
            "signature": "User clicked a reported phishing link",
            "user": "j.rivera",
            "host": "ws-2210",
        }
    )
    for index in range(5):
        records.append(
            {
                "timestamp": base + 2000 + index * 120,
                "source": "zeek",
                "type": "policy_violation",
                "severity": "low",
                "signature": "Outbound connection to a blocked category",
                "src_ip": f"10.0.0.{60 + index}",
                "host": f"ws-{3000 + index}",
            }
        )

    return records


def seed_store(store, base_ts: float | None = None):  # noqa: ANN001, ANN201
    """Ingest the demo data into a store."""
    from socdash.normalize import normalise
    from socdash.pipeline import ingest

    events = [normalise(record) for record in demo_records(base_ts)]
    return ingest(store, events)
