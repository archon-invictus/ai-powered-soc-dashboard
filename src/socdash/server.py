"""HTTP server: JSON API plus the dashboard.

Built on ``http.server`` rather than a framework. The surface is eight routes, and
the standard library handles that fine — adding FastAPI and uvicorn would buy
nothing but a dependency and a second process to manage.
"""

from __future__ import annotations

import json
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, urlparse

from socdash.metrics import compute_metrics
from socdash.models import Severity, Status
from socdash.normalize import NormalisationError, normalise
from socdash.pipeline import ingest
from socdash.store import Store
from socdash.ui import INDEX_HTML

__all__ = ["create_server", "SOCServer"]

_STATUS_ROUTE = re.compile(r"^/api/incidents/(\d+)/status$")


class SOCServer(ThreadingHTTPServer):
    """Threading server carrying the store and a quiet flag."""

    daemon_threads = True

    def __init__(self, address: tuple[str, int], store: Store, *, quiet: bool = True) -> None:
        super().__init__(address, _Handler)
        self.store = store
        self.quiet = quiet


def create_server(
    store: Store, host: str = "127.0.0.1", port: int = 8080, *, quiet: bool = True
) -> SOCServer:
    return SOCServer((host, port), store, quiet=quiet)


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server: SOCServer

    # -- plumbing -----------------------------------------------------------

    def log_message(self, *args) -> None:  # noqa: ANN002
        if not getattr(self.server, "quiet", True):
            super().log_message(*args)

    def _send(self, status: int, body: bytes, content_type: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, payload: Any, status: int = 200) -> None:
        self._send(status, json.dumps(payload).encode(), "application/json")

    def _error(self, status: int, message: str) -> None:
        self._json({"error": message}, status=status)

    def _body(self) -> Any:
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0:
            raise ValueError("empty request body")
        return json.loads(self.rfile.read(length).decode("utf-8"))

    # -- routes -------------------------------------------------------------

    def do_HEAD(self) -> None:  # noqa: N802
        self.do_GET()

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        path = parsed.path
        query = parse_qs(parsed.query)

        if path in ("/", "/index.html"):
            self._send(200, INDEX_HTML.encode(), "text/html; charset=utf-8")
            return

        if path == "/api/health":
            self._json({"status": "ok", "events": self.server.store.count_events()})
            return

        if path == "/api/incidents":
            status = query.get("status", [None])[0]
            limit = _int(query.get("limit", ["100"])[0], 100)
            incidents = self.server.store.list_incidents(
                status=Status.parse(status) if status else None, limit=limit
            )
            self._json([incident.to_dict() for incident in incidents])
            return

        if path == "/api/events":
            limit = _int(query.get("limit", ["50"])[0], 50)
            severity = Severity.parse(query.get("min_severity", ["INFO"])[0])
            events = self.server.store.list_events(limit=limit, min_severity=severity)
            self._json(
                [
                    {
                        "id": event.id,
                        "ts": event.ts,
                        "source": event.source,
                        "type": event.event_type,
                        "severity": event.severity.label,
                        "signature": event.signature,
                        "src_ip": event.src_ip,
                        "dst_ip": event.dst_ip,
                        "host": event.host,
                        "technique": event.technique,
                        "tactic": event.tactic,
                    }
                    for event in events
                ]
            )
            return

        if path == "/api/metrics":
            self._json(compute_metrics(self.server.store))
            return

        self._error(404, f"no route for {path}")

    def do_POST(self) -> None:  # noqa: N802
        path = urlparse(self.path).path

        if path == "/api/ingest":
            self._ingest()
            return

        match = _STATUS_ROUTE.match(path)
        if match:
            self._update_status(int(match.group(1)))
            return

        self._error(404, f"no route for {path}")

    def _ingest(self) -> None:
        try:
            payload = self._body()
        except (ValueError, json.JSONDecodeError) as exc:
            self._error(400, f"invalid JSON: {exc}")
            return

        records = payload if isinstance(payload, list) else payload.get("events", [])
        if not isinstance(records, list) or not records:
            self._error(400, "expected a JSON array of events, or {\"events\": [...]}")
            return

        try:
            events = [normalise(record) for record in records]
        except NormalisationError as exc:
            self._error(422, str(exc))
            return

        result = ingest(self.server.store, events)
        self._json(result.to_dict(), status=201)

    def _update_status(self, incident_id: int) -> None:
        try:
            payload = self._body()
        except (ValueError, json.JSONDecodeError) as exc:
            self._error(400, f"invalid JSON: {exc}")
            return

        status = Status.parse(payload.get("status", ""))
        assignee = payload.get("assignee")
        if not self.server.store.set_status(incident_id, status, assignee):
            self._error(404, f"no incident {incident_id}")
            return

        incident = self.server.store.get_incident(incident_id)
        self._json(incident.to_dict() if incident else {"status": status.value})


def _int(value: str, default: int) -> int:
    try:
        return max(1, min(int(value), 1000))
    except (TypeError, ValueError):
        return default
