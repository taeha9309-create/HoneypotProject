# 제출 계획 (기한 12/2) 과 12/1 새 배치 평가 절차

작성: 2026-11-29. 상태: Draft. 최신 결과와 동결 기록은 `docs/advancement-closeout.ko.md`, 평가기 사용법은 `docs/forward-evaluation.ko.md`, `docs/forward-rule-removal.ko.md`를 따른다.

## 1. 일정 (KST)

| 날짜 | 할 일 | 담당 |
|---|---|---|
| 11/29 (오늘) | 화면·테스트 점검, 동결 증거 백업, 새 배치 평가 경로 사전 점검 (이 문서) | Claude |
| 11/29~11/30 | 제출 시연 흐름 정리(시연 순서, 데이터 고정), 결과 요약 초안, 팀원에게 새 배치 전달 시각 재확인 | Claude, 사용자 |
| 11/30 | A 시트 사람 판정, 후보 검토 화면에서 후보 2개 승인/거부 | 사용자 (B 시트는 팀원) |
| 12/1 15:08 이후 | 새 배치 수신, 해시 검증, 평가용 DB 생성, E1·E3 실행 | 팀원(전달), Claude |
| 12/1 저녁 ~ 12/2 | κ 계산(판정이 오면), 결과 정리, 최종 점검, 제출 | Claude, 사용자 |

12/1 06:08:33 UTC(= 15:08:33 KST)가 F 이후 3일이 되는 시각이다. 수집이 그보다 일찍 끝난 배치는 동결 기준에 따라 **파일럿**으로 표기한다(결과가 의미 없다는 뜻은 아니고 표본 부족 표시다). 기한이 12/2라 배치가 늦으면 가진 데이터로 파일럿 결과를 내고 "추가 수집분은 같은 동결본으로 이어서 평가"라고 쓴다.

## 2. 12/1 실행 절차 (새 배치 평가)

전제: 예약 데이터(F 이후 수집분)는 아래 5단계 전까지 내용을 열어 보지 않는다. 개발 자료와 겹치는 세션은 평가기가 제외한다.

1. **수신 확인**: 팀원이 보낸 압축 파일의 SHA-256과 내부 `SHA256SUMS.txt`를 확인한다(2026-11-28 ZIP과 같은 방식). 수집 구간(UTC)·출처·해시를 받은 대로 기록한다.
2. **압축 해제**: 새 빈 폴더에 푼다(예: `D:\Honeypot\forward_20261201\raw`). 로그는 신뢰할 수 없는 데이터이므로 스크립트와 다른 폴더에 두고 명령은 실행하지 않는다.
3. **평가용 DB 생성**: 원본 로그를 `ingest.py`로 새 DB에 넣는다(출처별로).
   ```powershell
   python ingest.py "<raw 폴더>" --db work/advancement/forward/new_syd.db --source syd
   ```
   `sessions`·`commands` 형식은 평가기가 읽는 형식과 같다(2026-11-29 개발용 서울 로그 한 파일로 컬럼 확인: `source, session_id, src_ip, protocol, excluded, start_ts, end_ts, n_commands` 모두 존재).
4. **수신 기록 JSON 작성**: `collection_start_utc`, `collection_end_exclusive_utc`, `received_at_utc`, `previously_accessed`(사전 열람이 없었을 때만 `false`), `sources`(`seoul`·`syd` 중 실제 포함), `database_sha256`(3단계 DB). 사전 열람 여부는 데이터를 다루는 사람이 사실대로 쓴다.
5. **사전 점검** (2026-11-29 추가, 읽기 전용): 평가기가 입력 오류로 멈추기 전에 읽기 쉬운 문장으로 문제를 알려 준다. 막는 문제가 0건이어야 6단계로 간다.
   ```powershell
   python -m ml.analysis.forward_preflight --freeze work/advancement/FREEZE_F_20261128.json --receipt <수신기록.json> `
     --candidates work/advancement/T5/X06_freeze.json --development-db D:/Honeypot/repo/data/dashboard/ml.db `
     --new-db work/advancement/forward/new_syd.db --out work/advancement/forward/E3_result_20261201.json --out work/advancement/forward/E1_result_20261201.json
   ```
   점검 항목: 수신 기록 필수 항목, 수집 창·사전 열람 확인, DB 형식·무결성, DB 출처 이름(`syd`/`seoul`), 새 DB 해시, 동결 코드·후보·개발 DB·`cluster.py` 해시, 출력 파일 중복. 해시가 다를 때 **줄바꿈(CRLF/LF)만 다른지**도 알려 준다.
6. **평가 실행** (결과는 새 파일로, 기존 파일 덮어쓰기 금지):
   ```powershell
   python -m ml.analysis.forward_eval --freeze work/advancement/FREEZE_F_20261128.json --receipt <수신기록.json> `
     --candidates work/advancement/T5/X06_freeze.json --development-db D:/Honeypot/repo/data/dashboard/ml.db `
     --new-db work/advancement/forward/new_syd.db --out work/advancement/forward/E3_result_20261201.json
   python -m ml.analysis.forward_rule_removal --freeze work/advancement/FREEZE_F_20261128.json --receipt <수신기록.json> `
     --training-db work/advancement/FROZEN_BACKUP_20261128/frozen_training_ml_train.db `
     --development-db D:/Honeypot/repo/data/dashboard/ml.db --new-db work/advancement/forward/new_syd.db `
     --telnet-model work/advancement/FROZEN_BACKUP_20261128/frozen_telnet.joblib --out work/advancement/forward/E1_result_20261201.json
   ```
   (경로는 2026-11-29에 확인한 것: 동결 훈련 DB·텔넷 모델의 해시가 `FREEZE_F_20261128.json`과 일치하는 파일이다.)
7. **결과 보고**: 출처별 분모, 전체·미관측 결과와 신뢰구간, 노이즈, 규칙 중복을 보고한다. 파일럿이면 표기한다. 결과를 보고 후보·임계값을 바꾸지 않는다(바꾸려면 새 ID와 새 F).

## 3. 동결 증거 보존 (2026-11-29 조치)

- 동결 훈련 DB, 동결 텔넷 모델, X06 동결본, X04 동결본, 동결 시점 `rules.yaml`, `FREEZE_F_20261128.*`를 `work/advancement/FROZEN_BACKUP_20261128/`에 복사하고 `SHA256SUMS.txt`를 만들었다(원본과 해시 일치 확인).
- **주의**: `ml/analysis/grouping.py`나 `splits.py run`을 `work/advancement/T2`에 다시 돌리면 해당 폴더를 지우고 다시 만들어 동결 모델의 해시가 바뀐다. 재실행은 반드시 새 출력 폴더로 한다. 평가에는 위 백업 폴더의 파일을 쓴다.
- `work/`는 git 제외다. 이 PC 밖의 위치(외장 저장소 등)에 백업 폴더를 한 번 더 복사하기를 권한다.
- **줄바꿈 주의 (2026-11-29 확인)**: 동결 해시(`cluster.py` `a949b204…`, `rules.yaml` `96c85de7…`)는 이 PC 작업 사본의 **CRLF** 기준이다. 저장소에는 LF로 저장돼 있어 해시가 다르다(`cluster.py` `9008c4fe…`, `rules.yaml` `618e9cad…`). 그래서 **평가는 이 PC의 현재 작업 사본에서만 실행**하고, 새로 clone한 사본·다른 PC·Linux에서는 실행하지 않는다. 줄바꿈 설정(`core.autocrlf`)이나 `.gitattributes`를 바꾸지 않는다(바꾸면 동결 해시와 어긋난다). 다른 환경에서 꼭 필요하면 사전 점검이 "줄바꿈만 다르다"고 알려 주며, 그때는 CRLF로 맞춘 사본으로 실행한다.
- **동결 코드 사본**: `work/advancement/FROZEN_BACKUP_20261128/code_snapshot/`에 동결 코드 14개의 사본과 `MANIFEST.txt`를 두었다(해시 모두 일치 확인). 동결 대상 코드(`ml/cluster.py`, `ingest.py`, `match_signatures.py`, `ml/analysis/splits.py`, `grouping.py`, `forward_eval.py` 등)는 최종 평가 전에 수정하지 않는다. 고치려면 새 F를 정해야 한다.

## 4. 제출 시 말해야 할 것과 말하면 안 되는 것

- 말할 수 있는 것: 시그니처와 군집을 연결해 규칙 간극을 찾는 도구와 승인 절차(자동 반영 없음)를 만들었다. 현재 개발 데이터에서 **ML 군집이 편집 거리 묶음보다 낫다는 증거는 얻지 못했다**(미관측 순서 재현율 편집 거리 26.2%, ML 19.6%, 차이의 95% 구간 −19.2~+3.5%p). 새 데이터 평가는 동결 후 진행했고 기간이 짧으면 파일럿이다.
- 말하면 안 되는 것: 탐지율·정확도 향상, 신규 공격 발견, 성능 우위, 실제 AI 연동 완료(현재 제공자는 로컬 예시 로직), 사용자 가치 검증 완료(가설 상태).
- 11/18~25 구간은 개발·규칙 검증에 쓰여서 독립 평가가 아니다. 최종 독립 평가는 F 이후 데이터다.

## 5. 위험

1. 새 배치가 늦거나 짧으면 파일럿에 그친다.
2. 사람 판정이 늦으면 E2(사람 판정)와 κ는 "준비 완료, 결과 대기"로 보고한다. 판정 후보가 62개뿐이라 100개 목표에는 모자란다.
3. 원본 로그를 평가용 DB로 바꾸는 단계에서 형식 문제가 생길 수 있다(사전 점검은 개발용 서울 로그 한 파일로만 했다. 시드니 원본 로그 형식은 12/1에 처음 열어 본다).
4. 시연 때 서버를 비밀번호 없이 열어 두지 않는다(환경변수 `HONEYPOT_DASH_PASSWORD`로 보호 가능).
