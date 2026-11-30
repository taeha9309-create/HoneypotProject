# 대시보드를 AWS EC2에 배포하기 (Draft)

작성: 2026-11-30. 상태: **Draft, 서버에서 실행해 확인하지 못한 일반 절차**(Ubuntu 22.04 LTS 기준). 실제로 따라 하다가 막히면 그 단계의 오류 메시지를 기록해서 고친다.

## 0. 전제와 승인 기록
- 사용자가 2026-11-30에 **원본 IP가 들어 있는 대시보드 DB를 우리 AWS 서버에 올리는 것을 승인**했다("정보가 그렇게 중요하지 않다"). 보호 수단은 비밀번호와 HTTPS, 접속 제한이다.
- 서버에는 **대시보드용 DB만** 올린다. 원본 Cowrie 로그, AWS 키, 허니팟 접속 키는 올리지 않는다.
- **허니팟 서버와 분리된 새 인스턴스**를 쓴다(새 보안 그룹, 허니팟 키 재사용 금지).
- **최종 평가(F 이후)는 이 서버에서 하지 않는다.** 동결 해시가 이 PC 작업 사본의 줄바꿈(CRLF) 기준이다. 서버는 대시보드 보기용이다.
- 이 대화에 적었던 임시 비밀번호는 쓰지 않는다. 새 비밀번호를 만든다.

## 1. AWS 콘솔에서 (사용자가 직접)
1. **예산 알림**을 먼저 설정한다(Billing → Budgets, 예: 1달러 초과 알림). 현재 무료 한도 조건은 계정의 Billing 화면에서 확인한다.
2. **인스턴스**: Ubuntu 22.04 LTS, 메모리 1GB급(t3.micro)은 빠듯할 수 있어(추정) 2GB 이상이 편하다. 저장공간 20GB. 새 키 페어를 만든다.
3. **보안 그룹**(새로 만든다):
   - SSH 22번: **내 IP만**
   - HTTP 80, HTTPS 443: 접속할 사람의 IP만(교수님·조교 IP를 알 수 있으면 제한, 모르면 전체 허용하되 비밀번호와 HTTPS 필수)
   - 8501번은 열지 않는다(앱은 서버 안에서만 연다).
4. 공인 IP를 확인해 둔다(`<서버IP>`). 인스턴스를 껐다 켜면 바뀔 수 있다.

## 2. 내 PC에서 파일 준비 (PowerShell, 저장소 루트)
```powershell
# 코드: 저장소 HEAD를 압축 (git 제외 파일은 들어가지 않는다)
git archive --format=zip -o $env:TEMP\honeypot-code.zip HEAD
# 데이터: 대시보드 폴더를 복사해서 압축 (원본은 그대로 둔다)
Compress-Archive -Path D:\Honeypot\repo\data\dashboard\* -DestinationPath $env:TEMP\dashboard-data.zip -Force

scp -i <키파일.pem> $env:TEMP\honeypot-code.zip ubuntu@<서버IP>:~/
scp -i <키파일.pem> $env:TEMP\dashboard-data.zip ubuntu@<서버IP>:~/
# 후보 검토 화면이 읽는 작은 폴더 두 개(각 32KB)
scp -i <키파일.pem> -r work\review ubuntu@<서버IP>:~/review
scp -i <키파일.pem> -r work\advancement\T7a ubuntu@<서버IP>:~/T7a
```

## 3. 서버 설정 (SSH 접속 후)
```bash
sudo apt update && sudo apt install -y python3-venv python3-pip unzip nginx build-essential python3-dev

# 메모리가 1GB급이면 스왑 2GB (설치와 실행 중 메모리 부족 방지)
sudo fallocate -l 2G /swapfile && sudo chmod 600 /swapfile && sudo mkswap /swapfile && sudo swapon /swapfile
echo '/swapfile none swap sw 0 0' | sudo tee -a /etc/fstab

# 코드와 데이터 배치
mkdir -p ~/app ~/data/dashboard && cd ~/app && unzip -o ~/honeypot-code.zip
unzip -o ~/dashboard-data.zip -d ~/data/dashboard
mkdir -p ~/app/work/advancement && mv ~/review ~/app/work/review && mv ~/T7a ~/app/work/advancement/T7a

# 파이썬 환경 (버전은 requirements에 고정돼 있다)
python3 -m venv ~/venv && ~/venv/bin/pip install -U pip
~/venv/bin/pip install -r ~/app/streamlit_app/requirements.txt -r ~/app/ml/requirements.txt
```
`hdbscan` 설치에서 오래 걸리거나 실패하면 `build-essential`, `python3-dev`가 설치됐는지, 스왑이 켜졌는지 확인한다.

## 4. 비밀번호와 서비스
비밀번호는 평문 대신 **해시**로 넣는 것을 권한다. 내 PC에서 만든다(입력은 화면에 보이지 않는다).
```powershell
python -c "import hashlib,getpass;print('sha256:'+hashlib.sha256(getpass.getpass().encode()).hexdigest())"
```
서버:
```bash
sudo install -m 600 /dev/null /etc/honeypot-dash.env
sudo nano /etc/honeypot-dash.env      # 아래 두 줄을 적는다 (값은 직접 입력)
#   HONEYPOT_DASHBOARD_DATA=/home/ubuntu/data/dashboard
#   HONEYPOT_DASH_PASSWORD=sha256:<위에서 만든 해시>

sudo tee /etc/systemd/system/honeypot-dash.service >/dev/null <<'EOF'
[Unit]
Description=Honeypot dashboard
After=network.target
[Service]
User=ubuntu
WorkingDirectory=/home/ubuntu/app
EnvironmentFile=/etc/honeypot-dash.env
ExecStart=/home/ubuntu/venv/bin/python -m streamlit run streamlit_app/app.py --server.address 127.0.0.1 --server.port 8501 --server.headless true --browser.gatherUsageStats false
Restart=on-failure
[Install]
WantedBy=multi-user.target
EOF
sudo systemctl daemon-reload && sudo systemctl enable --now honeypot-dash
sudo systemctl status honeypot-dash --no-pager      # active (running)인지 확인
```

## 5. 먼저 SSH 터널로 확인 (nginx 설정 전에)
내 PC에서:
```powershell
ssh -i <키파일.pem> -L 8501:127.0.0.1:8501 ubuntu@<서버IP>
```
브라우저에서 `http://localhost:8501` → **비밀번호 화면**이 나오고, 입력하면 홈이 열리는지, **사이드바에 "규칙이 다릅니다" 경고가 없는지** 확인한다(줄바꿈 때문에 뜨던 경고는 코드로 고쳤다).

## 6. 외부 접속: nginx + HTTPS
```bash
sudo tee /etc/nginx/sites-available/honeypot-dash >/dev/null <<'EOF'
server {
  listen 80;
  server_name <도메인 또는 _>;
  location / {
    proxy_pass http://127.0.0.1:8501;
    proxy_http_version 1.1;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection "upgrade";
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_read_timeout 86400;
  }
}
EOF
sudo ln -sf /etc/nginx/sites-available/honeypot-dash /etc/nginx/sites-enabled/honeypot-dash
sudo rm -f /etc/nginx/sites-enabled/default && sudo nginx -t && sudo systemctl reload nginx
```
`Upgrade`/`Connection` 줄이 없으면 Streamlit 화면이 멈추거나 "Please wait" 상태로 남는다(웹소켓).

**HTTPS** (비밀번호가 평문으로 가지 않게 필수):
- **도메인이 있을 때**: 도메인의 A 레코드를 `<서버IP>`로 맞춘 뒤 `sudo apt install -y certbot python3-certbot-nginx && sudo certbot --nginx -d <도메인>`.
- **도메인이 없을 때**: 무료 터널(Cloudflare Tunnel 등)이 대안인데 **서비스 조건과 설치 방법을 확인하지 못했다.** 이 경우 트래픽이 제3자를 거치므로 데이터가 민감하지 않다는 승인 범위 안에서만 쓴다. HTTPS 없이 HTTP로 공개하지 않는다.

## 7. 확인 목록
- [ ] `https://<주소>`로 열면 비밀번호 화면이 먼저 뜬다(데이터가 보이지 않음)
- [ ] 틀린 비밀번호는 거부되고 5번 틀리면 60초 잠긴다
- [ ] 홈, 상세 현황, 후보 검토 메뉴가 열린다(메뉴 이름이 "후보 검토"인지)
- [ ] 사이드바에 규칙 경고가 없다
- [ ] 8501번 포트가 밖에서 열리지 않는다(`<서버IP>:8501` 접속 실패가 정상)
- [ ] SSH가 내 IP에서만 된다

## 8. 알아둘 점
- **후보 검토 화면은 승인·거부를 서버의 `work/review/candidates.db`에 기록한다.** 비밀번호를 아는 사람은 누구나 상태를 바꿀 수 있다. 시연 데이터라 허용하되, 중요한 기록은 내 PC 쪽을 기준으로 둔다.
- **위협 정보(IOC) 화면은 원본 IP를 표시하고 CSV/TXT로 내려받게 한다.** 이번 배포의 승인 범위(중요도 낮은 데이터) 안이지만, 접속 가능한 사람을 제한한다.
- 데이터 갱신: 새 `dashboard` 폴더를 zip으로 올려 `~/data/dashboard`를 교체하고 `sudo systemctl restart honeypot-dash`. 이 서버는 자동 갱신하지 않는다(준실시간은 제출 후 과제).
- 로그 확인: `sudo journalctl -u honeypot-dash -n 100 --no-pager`
- 제출 후: 인스턴스를 **중지**하거나 비밀번호를 바꾼다. 비용 항목(인스턴스 시간, 공인 IP, 저장공간)을 Billing에서 확인한다.

## 9. 확인하지 못한 것
- 이 순서를 실제 서버에서 실행해 보지 않았다(명령은 일반적인 Ubuntu 22.04 절차).
- 메모리 1GB급에서의 대시보드 성능, `hdbscan` 설치 소요 시간.
- 무료 한도 조건과 이 계정의 현재 인스턴스 사용량.
- 도메인 없이 HTTPS를 제공하는 방법의 조건.
