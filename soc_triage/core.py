"""Offline event normalization, conservative alert rules, and analyst review."""
from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import sqlite3
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id TEXT PRIMARY KEY,
    ts TEXT NOT NULL,
    event_type TEXT NOT NULL,
    actor TEXT NOT NULL,
    host TEXT NOT NULL,
    src_ip TEXT,
    detail TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS events_by_time ON events(ts);
CREATE TABLE IF NOT EXISTS alerts (
    id TEXT PRIMARY KEY,
    rule TEXT NOT NULL,
    severity TEXT NOT NULL CHECK(severity IN ('low','medium','high')),
    started_at TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    title TEXT NOT NULL,
    evidence TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('open','acknowledged','false_positive','resolved'))
);
CREATE TABLE IF NOT EXISTS reviews (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_id TEXT NOT NULL REFERENCES alerts(id),
    ts TEXT NOT NULL,
    analyst TEXT NOT NULL,
    prior_status TEXT NOT NULL,
    status TEXT NOT NULL,
    note TEXT NOT NULL
);
"""
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.@-]{0,127}\Z")
RFC3339 = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-]\d{2}:\d{2})\Z")
EVENT_TYPES = {"login_failure", "login_success", "endpoint_alert", "privilege_change", "policy_denied"}
REQUIRED = {"ts", "event_type", "actor", "host", "detail"}
ALLOWED = REQUIRED | {"src_ip"}
REVIEW_STATES = {"acknowledged", "false_positive", "resolved"}
MAX_INPUT_BYTES = 2_000_000
MAX_EVENTS = 10_000


def iso_utc(value: str) -> str:
    if not isinstance(value, str) or not RFC3339.fullmatch(value):
        raise ValueError("Timestamp must be an ISO timestamp with explicit timezone")
    if not value.endswith("Z") and (int(value[-5:-3]) > 23 or int(value[-2:]) > 59):
        raise ValueError("Invalid timezone offset")
    try:
        parsed = datetime.fromisoformat(value)
        return parsed.astimezone(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")
    except (ValueError, OverflowError) as exc:
        raise ValueError("Invalid timezone or date") from exc


def normalize_name(value, label):
    if not isinstance(value, str) or not NAME.fullmatch(value):
        raise ValueError(f"Invalid {label}; use up to 128 alphanumeric / ._@- characters")
    return value.lower()


def plain_text(value, label):
    if not isinstance(value, str) or not value.strip() or len(value) > 500 or not value.isprintable():
        raise ValueError(f"{label} must be printable text (1..500 characters)")
    return value.strip()


def stable_id(payload):
    return hashlib.sha256(json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()).hexdigest()


def normalize(event: dict) -> dict:
    if not isinstance(event, dict) or not REQUIRED.issubset(event) or set(event) - ALLOWED:
        raise ValueError("Event schema requires ts, event_type, actor, host, detail and optional src_ip")
    if not isinstance(event["event_type"], str) or event["event_type"] not in EVENT_TYPES:
        raise ValueError("Unknown event_type")
    source = event.get("src_ip")
    if source is not None:
        if not isinstance(source, str) or "%" in source:
            raise ValueError("Invalid source IP address")
        try:
            source = str(ipaddress.ip_address(source))
        except ValueError as exc:
            raise ValueError("Invalid source IP address") from exc
    item = {"ts": iso_utc(event["ts"]), "event_type": event["event_type"],
            "actor": normalize_name(event["actor"], "actor"),
            "host": normalize_name(event["host"], "host"),
            "src_ip": source, "detail": plain_text(event["detail"], "detail")}
    return {"id": stable_id(item), **item}


def read_jsonl(path: Path):
    """Parse and validate whole file before DB mutation; no network fetch."""
    with path.open("rb") as file:
        blob = file.read(MAX_INPUT_BYTES + 1)
    if len(blob) > MAX_INPUT_BYTES:
        raise ValueError("Input exceeds 2 MB limit")
    raw = blob.decode("utf-8")
    lines = raw.splitlines()
    if len(lines) > MAX_EVENTS:
        raise ValueError("Input exceeds 10,000 lines")
    def unique_fields(pairs):
        # Duas chaves iguais podem ocultar um valor contraditório no mesmo evento.
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(f"Duplicate JSON field: {key}")
            result[key] = value
        return result

    events = []
    for index, line in enumerate(lines, 1):
        if not line.strip():
            continue
        try:
            events.append(normalize(json.loads(line, object_pairs_hook=unique_fields)))
        except (ValueError, TypeError, RecursionError) as exc:
            raise ValueError(f"Invalid input at line {index}: {exc}") from exc
    return events


def bucket(ts):
    dt = datetime.fromisoformat(ts)
    return (dt - timedelta(minutes=dt.minute % 15, seconds=dt.second, microseconds=dt.microsecond)).isoformat().replace("+00:00", "Z")


def derive_alerts(events):
    """Rules are explainable heuristics, not attack attribution."""
    def alert(rule, severity, title, identity, evidence):
        members = sorted(evidence, key=lambda e: (e["ts"], e["id"]))
        return {"id": stable_id([rule, identity]), "rule": rule, "severity": severity,
                "title": title, "started_at": members[0]["ts"], "last_seen": members[-1]["ts"],
                "evidence": [e["id"] for e in members]}

    failure_groups = defaultdict(list)
    simple = {"endpoint_alert": ("endpoint_signal", "high", "Endpoint alert requires independent verification"),
              "privilege_change": ("privilege_review", "medium", "Privilege change requires authorization review"),
              "policy_denied": ("policy_denial", "low", "Policy denial recorded; inspect if unexpected")}
    alerts = []
    for event in events:
        kind = event["event_type"]
        if kind == "login_failure":
            key = (event["actor"], event["host"], bucket(event["ts"]))
            failure_groups[key].append(event)
        elif kind in simple:
            rule, severity, title = simple[kind]
            alerts.append(alert(rule, severity, title, event["id"], [event]))
    for key, evidence in failure_groups.items():
        if len(evidence) >= 3:
            alerts.append(alert("login_failure_burst", "medium",
                                "Repeated failed sign-ins within one UTC quarter-hour; investigate context",
                                key, evidence))
    return sorted(alerts, key=lambda a: (a["started_at"], a["id"]))


class Store:
    def __init__(self, path: str):
        self.db = sqlite3.connect(path)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA foreign_keys = ON")
        self.db.executescript(SCHEMA)

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.db.close()

    def ingest(self, path: Path):
        events = read_jsonl(path)
        inserted = 0
        with self.db:
            for event in events:
                cur = self.db.execute("""
                    INSERT OR IGNORE INTO events(id,ts,event_type,actor,host,src_ip,detail)
                    VALUES(:id,:ts,:event_type,:actor,:host,:src_ip,:detail)
                """, event)
                inserted += cur.rowcount
        return {"inserted": inserted, "duplicates": len(events)-inserted}

    def scan(self):
        events = [dict(row) for row in self.db.execute("SELECT * FROM events ORDER BY ts,id")]
        new, updated = 0, 0
        with self.db:
            for alert in derive_alerts(events):
                evidence = json.dumps(alert["evidence"])
                previous = self.db.execute("SELECT status,evidence FROM alerts WHERE id=?", (alert["id"],)).fetchone()
                if previous is None:
                    self.db.execute("""
                        INSERT INTO alerts(id,rule,severity,started_at,last_seen,title,evidence,status)
                        VALUES(:id,:rule,:severity,:started_at,:last_seen,:title,:evidence,'open')
                    """, {**alert, "evidence": evidence})
                    new += 1
                elif previous["evidence"] != evidence:
                    self.db.execute("UPDATE alerts SET evidence=?,started_at=?,last_seen=?,status='open' WHERE id=?",
                                    (evidence, alert["started_at"], alert["last_seen"], alert["id"]))
                    self.db.execute("""
                        INSERT INTO reviews(alert_id,ts,analyst,prior_status,status,note) VALUES(?,?,?,?,?,?)
                    """, (alert["id"], self.now(), "system", previous["status"], "open", "New evidence recognized by rule; review reopened"))
                    updated += 1
        return {"new_alerts": new, "updated_alerts": updated, "total_alerts": self.db.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]}

    @staticmethod
    def now():
        return iso_utc(datetime.now(timezone.utc).isoformat())

    def review(self, alert_id, analyst, state, note):
        analyst = normalize_name(analyst, "analyst")
        if analyst == "system":
            raise ValueError("system is reserved")
        if state not in REVIEW_STATES:
            raise ValueError("Invalid review status")
        note = plain_text(note, "Review note")
        # Aceite um prefixo somente quando não houver ambiguidade, facilitando o uso da CLI.
        if not isinstance(alert_id, str) or not re.fullmatch(r"[0-9a-f]{12,64}", alert_id):
            raise ValueError("Use a 12..64 character hexadecimal alert ID")
        rows = self.db.execute("SELECT id,status FROM alerts WHERE id LIKE ?", (alert_id + "%",)).fetchall()
        if len(rows) != 1:
            raise ValueError("Alert identifier not found or ambiguous")
        current = rows[0]
        with self.db:
            self.db.execute("UPDATE alerts SET status=? WHERE id=?", (state, current["id"]))
            self.db.execute("INSERT INTO reviews(alert_id,ts,analyst,prior_status,status,note) VALUES(?,?,?,?,?,?)",
                            (current["id"], self.now(), analyst, current["status"], state, note))
        return current["id"]

    def report(self):
        alerts = []
        for row in self.db.execute("SELECT * FROM alerts ORDER BY started_at,id"):
            alert = dict(row)
            alert["evidence"] = json.loads(alert["evidence"])
            alerts.append(alert)
        return {"events": [dict(r) for r in self.db.execute("SELECT * FROM events ORDER BY ts,id")],
                "alerts": alerts,
                "reviews": [dict(r) for r in self.db.execute("SELECT * FROM reviews ORDER BY id")]}
