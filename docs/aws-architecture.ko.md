# AWS 구축: S3 경유 로그 수집과 대시보드 서버 (Draft)

작성: 2026-12-02. 상태: **Draft, AWS에서 실행해 확인하지 못한 일반 절차**. 발표 12/9 기준 일정과 평가 보호 규칙을 포함한다. 서버 설치 자체는 `docs/deployment-ec2.ko.md`를 따른다.

## 1. 구조
```
허니팟 서울 (우리 계정) ──cron: 로그 복사만──▶ S3 버킷 (우리 계정, 비공개) ◀──읽기 전용── 대시보드 EC2 (우리 계정)
허니팟 시드니 (팀원 계정) ──cron: 로그 복사만──┘ (다른 계정이 허락받은 폴더에만 쓰기)
```
- 허니팟 서버는 **업로드 권한만**, 대시보드 서버는 **읽기 권한만** 가진다. 서버에 긴 수명 접속 키를 두지 않는다(IAM 역할 사용).
- 허니팟 서버가 뚫려도 버킷의 로그를 읽거나 지울 수 없다.
- 폴더 구분: `seoul/`(서울), `syd/`(시드니).

## 2. 평가를 지키는 규칙
- 최종 평가 데이터(F 2026-11-28 06:08:33 UTC 이후)는 평가 전에 **열거나 분석하지 않는다.** S3에 올리는 것은 복사일 뿐 분석이 아니다.
- 자동 갱신 스크립트(다음 단계)는 평가 완료 표시 파일 `EVAL_DONE`이 **없으면** 11/28 이후 날짜의 로그 파일은 적재하지 않는다.
- 새 배치 봉인(예: 12/6 15:08 KST)은 그 시점까지 올라온 파일의 이름·크기·체크섬 목록을 기록하는 것으로 한다. 수신 기록의 `previously_accessed`는 사실대로 적는다.
- 버킷은 **버전 관리**를 켠다(덮어써도 이전 버전이 남는다).

## 3. 일정
| 날짜 | 사용자 (AWS 콘솔) | Claude |
|---|---|---|
| 12/2 | 예산 알림, S3 버킷, 대시보드용 IAM 역할, 대시보드 EC2 생성 | 이 문서, 정책 JSON |
| 12/3 | 서울 허니팟에 업로드 역할 붙이기, 팀원에게 시드니 설정 요청 | 업로드·설치 스크립트 |
| 12/4~5 | HTTPS(도메인 또는 터널), 업로드 동작 확인 | 자동 갱신 스크립트와 날짜 차단(테스트 포함) |
| 12/6~7 | 새 배치 봉인 | 사전 점검, 최종 평가 |
| 12/7~8 | `EVAL_DONE` 만들기 | 자동 갱신 켜기, 리허설 |
| 12/9 | 발표 | |

## 4. 우리 계정에서 할 일 (순서대로)

### 4-1. 안전 설정
1. **예산 알림**: Billing → Budgets에서 월 예산(예: 1달러) 초과 알림을 만든다. 현재 무료 한도 조건은 Billing에서 확인한다.
2. 루트 계정에는 MFA를 켜고 평소에는 쓰지 않는다(IAM 사용자 사용).

### 4-2. S3 버킷 만들기 (콘솔)
- 이름: `honeypot-logs-<임의 문자열>` (전 세계에서 유일해야 함), 리전: 서울.
- **Object Ownership**: ACL 비활성화(Bucket owner enforced). 다른 계정이 올린 파일도 우리 소유가 된다.
- **Block all public access**: 전부 켠다.
- **Bucket Versioning**: Enable.
- 기본 암호화: SSE-S3(기본값).

### 4-3. 버킷 정책 (버킷 → Permissions → Bucket policy)
팀원 계정이 시드니 폴더에 업로드만 할 수 있게 하고, 암호화되지 않은 연결(HTTP)은 거부한다. `<...>` 값은 바꾼다. **팀원의 역할이 먼저 만들어져 있어야** 저장된다(없는 역할 ARN은 오류).
```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "DenyInsecureTransport",
      "Effect": "Deny",
      "Principal": "*",
      "Action": "s3:*",
      "Resource": ["arn:aws:s3:::<버킷>", "arn:aws:s3:::<버킷>/*"],
      "Condition": {"Bool": {"aws:SecureTransport": "false"}}
    },
    {
      "Sid": "AllowSydneyUploadOnly",
      "Effect": "Allow",
      "Principal": {"AWS": "arn:aws:iam::<팀원 계정 ID>:role/<팀원 EC2 역할 이름>"},
      "Action": "s3:PutObject",
      "Resource": "arn:aws:s3:::<버킷>/syd/*"
    }
  ]
}
```

### 4-4. 우리 쪽 IAM 역할 두 개 (IAM → Roles → Create role → AWS service → EC2)
**(a) `honeypot-seoul-uploader`** : 서울 허니팟 EC2에 붙인다. 정책:
```json
{"Version": "2012-10-17", "Statement": [
  {"Effect": "Allow", "Action": "s3:PutObject", "Resource": "arn:aws:s3:::<버킷>/seoul/*"}
]}
```
**(b) `dashboard-reader`** : 대시보드 EC2에 붙인다. 정책:
```json
{"Version": "2012-10-17", "Statement": [
  {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": "arn:aws:s3:::<버킷>"},
  {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::<버킷>/*"}
]}
```

### 4-5. 대시보드 EC2 만들기
`docs/deployment-ec2.ko.md` 1절 기준 + 다음을 추가한다.
- **메모리 2GB 이상**(재학습이 있어서, 추정). **IAM 역할 `dashboard-reader`를 붙인다**(Advanced details → IAM instance profile).
- 보안 그룹은 허니팟과 **분리**한 새 것을 쓴다.

### 4-6. 서울 허니팟에 업로드 설정
- 서울 허니팟 EC2 → Actions → Security → **Modify IAM role** → `honeypot-seoul-uploader`.
- 허니팟 서버에서 AWS CLI v2가 있는지 확인한다(`aws --version`). 없으면 AWS 공식 설치 파일로 설치한다.
- 아래 업로드 스크립트(6절)를 두고 cron에 등록한다. **수집 프로세스(Cowrie)는 건드리지 않는다.**

## 5. 팀원(다른 계정)이 할 일
팀원에게 이 순서로 요청한다. 우리 쪽 4-3이 팀원의 역할 ARN을 필요로 해서 **팀원이 먼저** 시작한다.
1. 자기 계정에서 시드니 허니팟 EC2용 **IAM 역할**을 만든다(EC2 용도). 아래 정책을 붙인다.
   ```json
   {"Version": "2012-10-17", "Statement": [
     {"Effect": "Allow", "Action": "s3:PutObject", "Resource": "arn:aws:s3:::<버킷>/syd/*"}
   ]}
   ```
2. **역할 ARN과 계정 ID**를 우리에게 알려 준다(`arn:aws:iam::<계정ID>:role/<이름>`). 비밀 정보는 아니지만 공개 채널에는 올리지 않는다.
3. 우리가 4-3 정책을 저장했다고 알리면, 시드니 허니팟 EC2에 그 역할을 붙인다(Modify IAM role).
4. 6절 스크립트를 `PREFIX="syd"`로 바꿔 설치하고 cron에 등록한다.
5. 동작 확인: `echo test > hello.txt && aws s3 cp hello.txt s3://<버킷>/syd/_test/hello.txt` 가 성공하는지(우리 쪽에서 콘솔로 파일이 보이면 완료).
- **액세스 키(AKIA…)를 만들어 보내는 방식은 쓰지 않는다.** 허니팟에 긴 수명 키가 남기 때문이다. 키를 메신저로 보내지 않는다.
- 팀원 서버는 **리전이 달라도**(시드니) 같은 버킷에 업로드할 수 있다(전송 비용은 작지만 Billing에서 확인).

## 6. 허니팟용 업로드 스크립트 (복사만, 원본은 건드리지 않음)
```bash
#!/bin/bash
# /home/ubuntu/upload_logs.sh  (경로·버킷·PREFIX는 환경에 맞게 바꾼다)
set -euo pipefail
BUCKET="<버킷>"
PREFIX="seoul"                                   # 시드니는 "syd"
LOGDIR="/home/cowrie/cowrie/var/log/cowrie"     # Cowrie 로그 폴더(환경마다 다름)
STATE="$HOME/.honeypot-s3-uploaded"; mkdir -p "$STATE"
for f in "$LOGDIR"/cowrie.json*; do
  [ -e "$f" ] || continue
  name=$(basename "$f")
  # 날짜가 붙은(회전 완료) 파일은 한 번만, 현재 파일(cowrie.json)은 매번 올린다
  if [ "$name" != "cowrie.json" ] && [ -e "$STATE/$name" ]; then continue; fi
  aws s3 cp "$f" "s3://$BUCKET/$PREFIX/$name" --only-show-errors
  if [ "$name" != "cowrie.json" ]; then touch "$STATE/$name"; fi
done
```
cron(30분마다): `*/30 * * * * /home/ubuntu/upload_logs.sh >> /home/ubuntu/upload.log 2>&1`
- 스크립트를 실행하는 사용자가 Cowrie 로그 파일을 **읽을 수 있어야** 한다(권한 확인).
- 업로드 파일의 무결성은 버킷 버전 관리와 팀원이 별도로 남기는 파일 해시 목록으로 확인한다.

## 7. 확인 목록
- [ ] 버킷에 퍼블릭 접근이 모두 차단돼 있다
- [ ] 서울 허니팟 업로드 후 `seoul/` 아래에 파일이 보인다
- [ ] 시드니 테스트 파일이 `syd/_test/`에 보인다
- [ ] 대시보드 EC2에서 `aws s3 ls s3://<버킷>/seoul/`가 되고, 쓰기(`aws s3 cp x s3://...`)는 **거부**된다
- [ ] 허니팟 서버에서 읽기(`aws s3 ls`, `aws s3 cp s3://... .`)는 **거부**된다
- [ ] Cowrie 수집이 중단 없이 계속된다(로그가 계속 늘어난다)
- [ ] 예산 알림이 설정돼 있다

## 8. 알아둘 점과 확인하지 못한 것
- **서울 허니팟을 수정하는 일이라 수집이 끊기지 않게** 역할 붙이기와 스크립트 등록만 한다. Cowrie 설정은 바꾸지 않는다.
- 우리 계정이 팀원 허니팟 로그의 보관소가 된다. 보관·삭제·공개 범위를 팀원과 합의한다(로그에는 IP가 들어 있다).
- 여기 쓴 콘솔 메뉴 이름과 정책은 일반적인 AWS 절차이며 **직접 실행해 확인하지 못했다.** 정책 저장 시 오류가 나면 메시지를 그대로 알려 달라.
- 다음 단계(대시보드 EC2의 자동 갱신 스크립트와 날짜 차단 로직)는 버킷이 만들어진 뒤에 구현한다.
