"""ml/analysis/forward_preflight.py 테스트. 모든 데이터는 테스트용 합성 값이다(실제 로그·DB 아님)."""
import hashlib
import json
import sqlite3
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from ml import cluster  # noqa: E402
from ml.analysis import forward_preflight as fp  # noqa: E402

NOW = datetime(2026, 12, 1, 9, 0, tzinfo=timezone.utc)


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def make_db(path, sources=("syd",), with_commands=True):
    con = sqlite3.connect(path)
    con.execute("CREATE TABLE sessions (source TEXT, session_id TEXT, src_ip TEXT, protocol TEXT, excluded INT,"
                " start_ts TEXT, end_ts TEXT, n_commands INT)")
    con.execute("CREATE TABLE commands (source TEXT, session_id TEXT, ts TEXT, command TEXT)")
    for i, source in enumerate(sources):
        con.execute("INSERT INTO sessions VALUES (?,?,?,?,?,?,?,?)",
                    (source, f"s{i}", "192.0.2.1", "telnet", 0, "2026-11-29T01:00:00Z", "2026-11-29T01:00:05Z", 1))
        if with_commands:
            con.execute("INSERT INTO commands VALUES (?,?,?,?)", (source, f"s{i}", "2026-11-29T01:00:01Z", "sh"))
    con.commit()
    con.close()


class LineEndingHintTests(unittest.TestCase):
    def test_same_content_different_line_endings_is_named(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "f.py"
            path.write_bytes(b"a = 1\nb = 2\n")                                  # LF 사본
            expected = hashlib.sha256(b"a = 1\r\nb = 2\r\n").hexdigest()        # 동결은 CRLF 기준
            message = fp.hash_mismatch_message(path, expected, "코드 f.py")
            self.assertIn("줄바꿈만 다릅니다", message)
            self.assertIn("CRLF", message)

    def test_real_content_change_is_not_blamed_on_line_endings(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "f.py"
            path.write_bytes(b"a = 1\n")
            message = fp.hash_mismatch_message(path, hashlib.sha256(b"a = 2\n").hexdigest(), "코드 f.py")
            self.assertNotIn("줄바꿈만", message)
            self.assertIn("바뀌었습니다", message)


class ReceiptKeyTests(unittest.TestCase):
    def test_missing_keys_are_named(self):
        problems = fp.check_receipt_keys({"collection_start_utc": "x"})
        joined = " ".join(problems)
        for key in ("collection_end_exclusive_utc", "received_at_utc", "previously_accessed", "sources",
                    "database_sha256"):
            self.assertIn(key, joined)

    def test_complete_receipt_has_no_problems(self):
        receipt = {k: "x" for k in fp.REQUIRED_RECEIPT}
        self.assertEqual(fp.check_receipt_keys(receipt), [])


class SourceNameTests(unittest.TestCase):
    def test_unknown_source_name_is_failure_with_hint(self):
        level, msg = fp.check_sources({"Sydney"}, {"syd"})[0]
        self.assertEqual(level, "FAIL")
        self.assertIn("--source", msg)

    def test_source_outside_receipt_is_warning(self):
        results = fp.check_sources({"syd", "seoul"}, {"syd"})
        self.assertTrue(any(level == "WARN" and "seoul" in msg for level, msg in results))

    def test_matching_sources_ok(self):
        self.assertEqual([level for level, _ in fp.check_sources({"syd"}, {"syd"})], ["OK"])


class SchemaTests(unittest.TestCase):
    def test_missing_column_reported(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "bad.db"
            con = sqlite3.connect(db)
            con.execute("CREATE TABLE sessions (source TEXT, session_id TEXT)")
            con.execute("CREATE TABLE commands (source TEXT, session_id TEXT, ts TEXT, command TEXT)")
            con.commit()
            con.close()
            problems = fp.check_schema(db)
            self.assertTrue(any("n_commands" in p for p in problems))

    def test_good_schema(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "ok.db"
            make_db(db)
            self.assertEqual(fp.check_schema(db), [])

    def test_not_a_database_is_readable_failure_not_traceback(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "junk.db"
            bad.write_bytes(b"this is not sqlite")
            problems = fp.check_schema(bad)
            self.assertTrue(problems)


class RunChecksTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        (self.root / "code.py").write_text("x = 1\n")
        self.dev_db = self.root / "dev.db"
        make_db(self.dev_db, ("seoul",))
        self.new_db = self.root / "new.db"
        make_db(self.new_db, ("syd",))
        self.candidates = self.root / "cand.json"
        self.candidates.write_text(json.dumps({
            "frozen_at_utc": "2026-11-28T05:00:00+00:00",
            "development_input_sha256": {"ml.db": sha(self.dev_db)},
            "normalizer": {"cluster_py_sha256": sha(cluster.__file__)}}))
        self.freeze = self.root / "freeze.json"
        self.freeze.write_text(json.dumps({
            "status": "confirmed", "frozen_at_utc": "2026-11-28T06:08:33+00:00", "min_days": 3,
            "min_telnet_sessions": 100, "candidate_manifest_sha256": sha(self.candidates),
            "code_sha256": {"code.py": sha(self.root / "code.py")}}))
        self.receipt = self.root / "receipt.json"
        self.write_receipt()

    def tearDown(self):
        self.tmp.cleanup()

    def write_receipt(self, **override):
        data = {"collection_start_utc": "2026-11-28T06:08:33+00:00",
                "collection_end_exclusive_utc": "2026-12-01T06:08:33+00:00",
                "received_at_utc": "2026-12-01T07:00:00+00:00", "previously_accessed": False,
                "sources": ["syd"], "database_sha256": sha(self.new_db)}
        data.update(override)
        self.receipt.write_text(json.dumps(data))

    def run_it(self, out=None):
        return fp.run_checks(self.freeze, self.receipt, self.candidates, self.dev_db, self.new_db,
                             out or [self.root / "result.json"], root=self.root, now=NOW)

    def levels(self, results):
        return [level for level, _ in results]

    def test_all_good(self):
        results = self.run_it()
        self.assertNotIn("FAIL", self.levels(results), results)

    def test_receipt_missing_key_is_readable_failure(self):
        self.receipt.write_text(json.dumps({"sources": ["syd"]}))
        results = self.run_it()
        self.assertIn("FAIL", self.levels(results))
        self.assertTrue(any("received_at_utc" in msg for _, msg in results))

    def test_database_hash_mismatch(self):
        self.write_receipt(database_sha256="f" * 64)
        results = self.run_it()
        self.assertTrue(any(level == "FAIL" and "database_sha256" in msg for level, msg in results))

    def test_previously_accessed_true_fails(self):
        self.write_receipt(previously_accessed=True)
        self.assertIn("FAIL", self.levels(self.run_it()))

    def test_missing_file_gives_message_not_exception(self):
        self.new_db.unlink()
        results = self.run_it()
        self.assertTrue(any(level == "FAIL" and "new.db" in msg for level, msg in results))

    def test_output_path_must_not_exist(self):
        out = self.root / "existing.json"
        out.write_text("{}")
        results = self.run_it([out])
        self.assertTrue(any(level == "FAIL" and "existing.json" in msg for level, msg in results))

    def test_frozen_code_change_detected(self):
        (self.root / "code.py").write_text("x = 2\n")
        results = self.run_it()
        self.assertTrue(any(level == "FAIL" and "code.py" in msg for level, msg in results))

    def test_new_db_equal_to_development_db_fails(self):
        self.write_receipt(database_sha256=sha(self.dev_db))
        self.new_db.write_bytes(self.dev_db.read_bytes())
        results = self.run_it()
        self.assertIn("FAIL", self.levels(results))

    def test_source_name_mismatch_in_db(self):
        make_db_path = self.root / "new2.db"
        make_db(make_db_path, ("Sydney",))
        self.new_db.write_bytes(make_db_path.read_bytes())
        self.write_receipt()
        results = self.run_it()
        self.assertTrue(any(level == "FAIL" and "--source" in msg for level, msg in results))


if __name__ == "__main__":
    unittest.main()
