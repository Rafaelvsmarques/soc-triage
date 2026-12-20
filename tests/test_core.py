import json
import tempfile
import unittest
from pathlib import Path

from soc_triage.core import Store, normalize, derive_alerts, iso_utc, read_jsonl

EXAMPLE = Path(__file__).resolve().parent.parent / "examples" / "synthetic-events.jsonl"

BASE = {"ts":"2026-12-18T12:00:00Z","event_type":"login_failure","actor":"Demo-User",
        "host":"DEMO-PORTAL","src_ip":"192.0.2.1","detail":"Synthetic record"}


class NormalizationTests(unittest.TestCase):
    def test_utc_and_case(self):
        event = normalize(BASE)
        duplicate = normalize({**BASE, "ts":"2026-12-18T09:00:00-03:00", "actor":"demo-user"})
        self.assertEqual(event, duplicate)
        self.assertEqual("2026-12-18T12:00:00.000000Z", event["ts"])

    def test_invalid_timestamp(self):
        for ts in ["2026-12-18T12:01:00", "2026-13-01T12:01:00Z", "2026-12-18T12:01:00+99:00", "2026-12-18T12:01:00+00:60", "today"]:
            with self.subTest(ts=ts), self.assertRaises(ValueError):
                iso_utc(ts)

    def test_schema_and_types(self):
        for item in [{}, {**BASE,"extra":"x"}, {**BASE,"event_type":[]}, {**BASE,"event_type":"unknown"},
                     {**BASE,"src_ip":"not-ip"}, {**BASE,"actor":"bad\nlog"}, {**BASE,"detail":"x\n"}]:
            with self.subTest(item=item), self.assertRaises(ValueError):
                normalize(item)

    def test_ipv6_normalization(self):
        self.assertEqual("2001:db8::1", normalize({**BASE,"src_ip":"2001:0db8:0:0:0:0:0:0001"})["src_ip"])

    def test_burst_requires_three_and_same_bucket(self):
        events = [normalize({**BASE,"ts":ts}) for ts in ["2026-12-18T12:00:00Z",
                   "2026-12-18T12:01:00Z","2026-12-18T12:15:00Z"]]
        self.assertEqual([], derive_alerts(events))
        events.append(normalize({**BASE,"ts":"2026-12-18T12:05:00Z"}))
        alerts = derive_alerts(events)
        self.assertEqual(1,len(alerts))
        self.assertEqual("medium",alerts[0]["severity"])


class StoreTests(unittest.TestCase):
    def setUp(self):
        self.store = Store(":memory:")
        self.temp = tempfile.TemporaryDirectory()

    def tearDown(self):
        self.store.db.close()
        self.temp.cleanup()

    def write_events(self, *events):
        p = Path(self.temp.name)/"input.jsonl"
        p.write_text("\n".join(json.dumps(e) for e in events), encoding="utf-8")
        return p

    def test_idempotent_import_and_scan(self):
        self.assertEqual({"inserted":7,"duplicates":0},self.store.ingest(EXAMPLE))
        self.assertEqual({"inserted":0,"duplicates":7},self.store.ingest(EXAMPLE))
        self.assertEqual({"new_alerts":4,"updated_alerts":0,"total_alerts":4},self.store.scan())
        self.assertEqual({"new_alerts":0,"updated_alerts":0,"total_alerts":4},self.store.scan())

    def test_invalid_input_is_atomic(self):
        path = self.write_events(BASE,{**BASE,"ts":"invalid"})
        with self.assertRaisesRegex(ValueError,"line 2"):
            self.store.ingest(path)
        self.assertEqual([],self.store.report()["events"])

    def test_duplicate_json_keys_rejected_atomically(self):
        path = self.write_events(BASE)
        # Chave repetida torna a identidade do evento ambígua, mesmo se o parser escolher a última.
        line = json.dumps(BASE).replace('"actor":', '"actor":"Other-User","actor":')
        with path.open("a", encoding="utf-8") as output:
            output.write("\n" + line)
        with self.assertRaisesRegex(ValueError, "line 2"):
            self.store.ingest(path)
        self.assertEqual([], self.store.report()["events"])

    def test_deeply_nested_json_rejected_without_partial_import(self):
        path = self.write_events(BASE)
        with path.open("a", encoding="utf-8") as output:
            output.write("\n" + "[" * 10000 + "null" + "]" * 10000)
        with self.assertRaisesRegex(ValueError, "line 2"):
            self.store.ingest(path)
        self.assertEqual([], self.store.report()["events"])

    def test_reviews_stable_after_rescan(self):
        self.store.ingest(EXAMPLE)
        self.store.scan()
        alert = self.store.report()["alerts"][0]
        self.store.review(alert["id"][:12],"analyst-demo","false_positive","Helpdesk verified user error")
        self.store.scan()
        report = self.store.report()
        self.assertEqual("false_positive",report["alerts"][0]["status"])
        self.assertEqual(1,len(report["reviews"]))
        self.assertEqual("open",report["reviews"][0]["prior_status"])

    def test_new_evidence_reopens_review(self):
        self.store.ingest(EXAMPLE)
        self.store.scan()
        alert = self.store.report()["alerts"][0]
        self.store.review(alert["id"],"analyst-demo","resolved","Reviewed prior records")
        self.store.ingest(self.write_events({**BASE,"ts":"2026-12-18T12:12:00Z"}))
        result = self.store.scan()
        self.assertEqual(1,result["updated_alerts"])
        report = self.store.report()
        self.assertEqual("open",report["alerts"][0]["status"])
        self.assertEqual(4,len(report["alerts"][0]["evidence"]))
        self.assertEqual("system",report["reviews"][-1]["analyst"])

    def test_bad_review_does_not_change_state(self):
        self.store.ingest(EXAMPLE)
        self.store.scan()
        alert = self.store.report()["alerts"][0]
        with self.assertRaises(ValueError):
            self.store.review(alert["id"],"system","resolved","bad")
        with self.assertRaises(ValueError):
            self.store.review(alert["id"],"analyst","unknown","bad")
        with self.assertRaises(ValueError):
            self.store.review("a"*12,"analyst","resolved","bad")
        self.assertEqual([],self.store.report()["reviews"])

    def test_timeline_sorted(self):
        self.store.ingest(EXAMPLE)
        self.store.scan()
        report = self.store.report()
        self.assertEqual(sorted(e["ts"] for e in report["events"]),[e["ts"] for e in report["events"]])
        self.assertEqual(["medium","medium","low","high"],[a["severity"] for a in report["alerts"]])

    def test_persists_between_sessions(self):
        path = str(Path(self.temp.name)/"db.sqlite3")
        with Store(path) as first:
            first.ingest(EXAMPLE)
            first.scan()
        with Store(path) as second:
            self.assertEqual(4,len(second.report()["alerts"]))
