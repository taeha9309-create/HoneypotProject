"""F 이후 새 배치 평가 전에 입력을 미리 점검한다(읽기 전용).

`forward_eval`/`forward_rule_removal`은 입력이 틀리면 에러 추적 메시지로 멈춘다. 이 도구는 같은 조건을 먼저 확인해서
무엇이 틀렸는지 알기 쉬운 문장으로 알려 준다. 동결된 코드는 수정하지 않고 그 함수(`check_window`)를 그대로 호출만 한다.

사용법 (저장소 루트에서):
    python -m ml.analysis.forward_preflight --freeze work/advancement/FREEZE_F_20261128.json --receipt <수신기록.json> \
        --candidates work/advancement/T5/X06_freeze.json --development-db D:/Honeypot/repo/data/dashboard/ml.db \
        --new-db <신규평가.db> --out work/advancement/forward/E3_result.json [--out ...E1_result.json]

종료 코드: 0 = 막는 문제 없음(경고는 있을 수 있음), 1 = 막는 문제 있음.
이 도구는 점검만 하고 평가를 실행하지 않는다. 세션 ID·IP·명령 원문은 출력하지 않는다.
"""
import argparse
import hashlib
import json
import sqlite3
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

VALID_SOURCES = {"seoul", "syd"}
REQUIRED_RECEIPT = ("collection_start_utc", "collection_end_exclusive_utc", "received_at_utc",
                    "previously_accessed", "sources", "database_sha256")
SCHEMA = {
    "sessions": ("source", "session_id", "src_ip", "protocol", "excluded", "start_ts", "end_ts", "n_commands"),
    "commands": ("source", "session_id", "ts", "command"),
}


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def hash_mismatch_message(path, expected, label):
    """해시가 다를 때 이유를 최대한 알려 준다. 내용은 같고 줄바꿈(CRLF/LF)만 다른 경우를 따로 알린다."""
    data = Path(path).read_bytes()
    lf = data.replace(b"\r\n", b"\n")
    variants = {"LF": lf, "CRLF": lf.replace(b"\n", b"\r\n")}
    for name, blob in variants.items():
        if hashlib.sha256(blob).hexdigest() == expected:
            return (f"{label}: 내용은 같고 줄바꿈만 다릅니다(동결 기록은 {name} 기준). 동결을 만든 PC의 작업 사본에서 "
                    f"실행하거나, 줄바꿈을 {name}로 맞춘 사본으로 실행하세요. 동결된 파일은 고치지 마세요.")
    return f"{label}: 동결 기록과 해시가 다릅니다(파일이 바뀌었습니다)."


def check_receipt_keys(receipt):
    missing = [k for k in REQUIRED_RECEIPT if k not in receipt]
    return [f"수신 기록에 필수 항목이 없습니다: {k}" for k in missing]


def check_sources(db_sources, receipt_sources):
    results = []
    for unknown in sorted(set(db_sources) - VALID_SOURCES):
        results.append(("FAIL", f"DB의 출처 이름 '{unknown}'이 seoul/syd가 아닙니다. 원본 로그를 ingest.py로 넣을 때 "
                                f"--source syd (또는 seoul)를 지정해서 다시 만드세요. 그대로 두면 전부 평가에서 제외됩니다."))
    for outside in sorted((set(db_sources) & VALID_SOURCES) - set(receipt_sources)):
        results.append(("WARN", f"DB에 수신 기록에 없는 출처 '{outside}'가 있습니다. 해당 세션은 평가에서 제외됩니다."))
    if not results:
        results.append(("OK", "DB 출처 이름이 수신 기록과 맞습니다."))
    return results


def check_schema(path):
    """새 DB가 평가기가 읽는 형식인지 확인한다. 문제 목록(비어 있으면 정상)을 돌려준다."""
    problems = []
    try:
        con = sqlite3.connect(Path(path).resolve().as_uri() + "?mode=ro", uri=True)
        try:
            if con.execute("PRAGMA quick_check").fetchone()[0] != "ok":
                problems.append("DB 무결성 검사(quick_check)에 실패했습니다. 파일이 손상됐을 수 있습니다.")
            for table, columns in SCHEMA.items():
                have = [r[1] for r in con.execute(f'PRAGMA table_info("{table}")')]
                if not have:
                    problems.append(f"테이블 '{table}'이 없습니다.")
                    continue
                for column in columns:
                    if column not in have:
                        problems.append(f"테이블 '{table}'에 컬럼 '{column}'이 없습니다.")
        finally:
            con.close()
    except sqlite3.Error as error:
        problems.append(f"SQLite DB로 열 수 없습니다: {error}")
    return problems


def _load_json(path, label, results):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except FileNotFoundError:
        results.append(("FAIL", f"{label} 파일이 없습니다: {path}"))
    except (OSError, ValueError) as error:
        results.append(("FAIL", f"{label} 파일을 읽을 수 없습니다({path}): {error}"))
    return None


def _window_counts(new_db, start, end):
    """수집 창 안에서 시작한 텔넷 명령 세션 수의 대략치(최종 판단은 평가기가 한다)."""
    from match_signatures import event_time
    total = inside = 0
    con = sqlite3.connect(Path(new_db).resolve().as_uri() + "?mode=ro", uri=True)
    try:
        for protocol, excluded, n, began in con.execute("SELECT protocol, excluded, n_commands, start_ts FROM sessions"):
            total += 1
            moment = event_time(began)
            if protocol == "telnet" and not excluded and n and moment is not None and start <= moment < end:
                inside += 1
    finally:
        con.close()
    return total, inside


def run_checks(freeze, receipt, candidates, development_db, new_db, outputs, root=ROOT, now=None):
    from ml.analysis import forward_eval
    root = Path(root)
    results = []
    now = now or datetime.now(timezone.utc)

    for label, path in (("동결 기록", freeze), ("수신 기록", receipt), ("후보 동결본", candidates),
                        ("개발 DB", development_db), ("새 평가 DB", new_db)):
        if not Path(path).exists():
            results.append(("FAIL", f"{label} 파일이 없습니다: {path}"))
    for out in outputs:
        if Path(out).exists():
            results.append(("FAIL", f"출력 파일이 이미 있습니다(덮어쓰기 금지): {out}"))
    plan = _load_json(freeze, "동결 기록", results) if Path(freeze).exists() else None
    rec = _load_json(receipt, "수신 기록", results) if Path(receipt).exists() else None
    cand = _load_json(candidates, "후보 동결본", results) if Path(candidates).exists() else None

    if plan is not None:
        for relative, expected in sorted((plan.get("code_sha256") or {}).items()):
            target = root / relative
            if not target.exists():
                results.append(("FAIL", f"동결된 코드 파일이 없습니다: {relative}"))
            elif sha256_file(target) != expected:
                results.append(("FAIL", hash_mismatch_message(target, expected, f"동결된 코드 {relative}")))
        if not any(level == "FAIL" and "동결된 코드" in msg for level, msg in results):
            results.append(("OK", "동결된 코드 해시가 모두 일치합니다."))

    if rec is not None:
        problems = check_receipt_keys(rec)
        results += [("FAIL", p) for p in problems]
        if plan is not None and not problems:
            try:
                start, end, sources = forward_eval.check_window(plan, rec, now)
                results.append(("OK", f"수집 창 확인: {start.isoformat()} ~ {end.isoformat()} (제외), 출처 {sorted(sources)}"))
                if Path(new_db).exists() and not check_schema(new_db):
                    total, inside = _window_counts(new_db, start, end)
                    results.append(("OK", f"새 DB 세션 {total:,}개, 수집 창 안의 텔넷 명령 세션 약 {inside:,}개 "
                                          f"(개발 자료와의 중복은 평가기가 제외합니다)."))
                    with sqlite3.connect(Path(new_db).resolve().as_uri() + "?mode=ro", uri=True) as con:
                        db_sources = {r[0] for r in con.execute("SELECT DISTINCT source FROM sessions")}
                    results += check_sources(db_sources, sources)
                    if plan.get("min_telnet_sessions") and inside < plan["min_telnet_sessions"]:
                        results.append(("WARN", f"적격 텔넷 세션이 동결 기준({plan['min_telnet_sessions']}개)보다 적어 파일럿으로 표시됩니다."))
                    if end - start < timedelta(days=plan.get("min_days", 0)):
                        results.append(("WARN", f"수집 기간이 동결 기준({plan['min_days']}일)보다 짧아 파일럿으로 표시됩니다."))
            except (ValueError, KeyError, TypeError) as error:
                results.append(("FAIL", f"동결·수신 기록 검증에 실패했습니다: {error}"))

    if Path(new_db).exists():
        for problem in check_schema(new_db):
            results.append(("FAIL", f"새 평가 DB: {problem}"))
        if rec is not None and "database_sha256" in rec:
            actual = sha256_file(new_db)
            if actual != rec["database_sha256"]:
                results.append(("FAIL", "새 평가 DB의 해시가 수신 기록의 database_sha256과 다릅니다. DB를 다시 만들었다면 "
                                        "수신 기록의 해시를 최종 파일 기준으로 다시 적으세요."))
            elif cand is not None and actual in (cand.get("development_input_sha256") or {}).values():
                results.append(("FAIL", "새 평가 DB가 보관 개발 DB와 같은 파일입니다. 평가용 새 배치가 아닙니다."))
            else:
                results.append(("OK", "새 평가 DB 해시가 수신 기록과 일치합니다."))

    if plan is not None and cand is not None and Path(candidates).exists():
        if sha256_file(candidates) != plan.get("candidate_manifest_sha256"):
            results.append(("FAIL", hash_mismatch_message(candidates, plan.get("candidate_manifest_sha256"), "후보 동결본")))
        else:
            results.append(("OK", "후보 동결본 해시가 동결 기록과 일치합니다."))
        dev_expected = (cand.get("development_input_sha256") or {}).get("ml.db")
        if Path(development_db).exists() and dev_expected and sha256_file(development_db) != dev_expected:
            results.append(("FAIL", "개발 DB 해시가 후보 동결본의 기록과 다릅니다."))
        elif Path(development_db).exists() and dev_expected:
            results.append(("OK", "개발 DB 해시가 후보 동결본과 일치합니다."))
        cluster_expected = (cand.get("normalizer") or {}).get("cluster_py_sha256")
        if cluster_expected:
            from ml import cluster
            if sha256_file(cluster.__file__) != cluster_expected:
                results.append(("FAIL", hash_mismatch_message(cluster.__file__, cluster_expected, "ml/cluster.py")))
            else:
                results.append(("OK", "ml/cluster.py 해시가 동결 기록과 일치합니다."))
        else:
            results.append(("WARN", "후보 동결본에 cluster.py 해시가 없어 확인하지 못했습니다."))
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    for name in ("freeze", "receipt", "candidates", "development-db", "new-db"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--out", type=Path, action="append", default=[], help="예정된 결과 파일(이미 있으면 실패). 여러 번 지정 가능")
    args = parser.parse_args()
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except (AttributeError, ValueError):
        pass
    results = run_checks(args.freeze, args.receipt, args.candidates, args.development_db, args.new_db, args.out)
    for level, message in results:
        print(f"[{level}] {message}")
    failed = sum(1 for level, _ in results if level == "FAIL")
    warned = sum(1 for level, _ in results if level == "WARN")
    print(f"\n점검 결과: 막는 문제 {failed}건, 경고 {warned}건")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
