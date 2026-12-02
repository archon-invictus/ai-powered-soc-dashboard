"""CLI behaviour."""

import json
from pathlib import Path

from socdash.cli import main


def _db(tmp_path: Path) -> str:
    return str(tmp_path / "soc.db")


def test_seed_populates_database(tmp_path, capsys):
    assert main(["--db", _db(tmp_path), "seed"]) == 0
    assert "seeded" in capsys.readouterr().out


def test_stats_text_output(tmp_path, capsys):
    db = _db(tmp_path)
    main(["--db", db, "seed"])
    assert main(["--db", db, "stats"]) == 0
    out = capsys.readouterr().out
    assert "events" in out
    assert "incidents" in out


def test_stats_json_output(tmp_path, capsys):
    db = _db(tmp_path)
    main(["--db", db, "seed"])
    capsys.readouterr()  # discard the seed line so only JSON remains
    assert main(["--db", db, "stats", "--format", "json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["events"] > 0


def test_ingest_json_file(tmp_path, capsys):
    events = tmp_path / "events.json"
    events.write_text(
        json.dumps(
            [
                {"timestamp": 1700000000, "type": "port_scan", "severity": "medium",
                 "src_ip": "198.51.100.9"},
                {"timestamp": 1700000060, "type": "port_scan", "severity": "medium",
                 "src_ip": "198.51.100.9"},
            ]
        )
    )
    assert main(["--db", _db(tmp_path), "ingest", str(events)]) == 0
    assert "ingested 2 events" in capsys.readouterr().out


def test_ingest_missing_file_exits_two(tmp_path):
    assert main(["--db", _db(tmp_path), "ingest", str(tmp_path / "nope.json")]) == 2


def test_ingest_empty_file_exits_one(tmp_path):
    empty = tmp_path / "empty.json"
    empty.write_text("")
    assert main(["--db", _db(tmp_path), "ingest", str(empty)]) == 1


def test_ingest_malformed_json_exits_two(tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text("{not json")
    assert main(["--db", _db(tmp_path), "ingest", str(bad)]) == 2


def test_database_file_is_created(tmp_path):
    db = _db(tmp_path)
    main(["--db", db, "seed"])
    assert Path(db).exists()
