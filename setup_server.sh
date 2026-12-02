#!/usr/bin/env bash
# img.panbyeol 서버를 "주소만 치면 접속"되도록 한 번에 설정한다.
#   실행:  bash ~/img.panbyeol/setup_server.sh     (sudo 비밀번호를 한 번 묻는다)
# 하는 일: pip/venv 설치 → 라이브러리 설치 → 자동 시작 서비스 등록 → 내부망(LAN)에서만 8000 포트 허용
# 주의: 내부망의 다른 PC에서 로그인 없이 업로드·검사 화면에 접속할 수 있게 된다. 인터넷에 직접 노출하지 말 것.
set -euo pipefail
cd "$(dirname "$(readlink -f "$0")")"
APP_DIR="$PWD"
PORT=8000

echo "[1/5] pip, venv 설치 (sudo)"
sudo apt-get update -qq
sudo apt-get install -y python3-pip python3-venv

echo "[2/5] 가상환경과 라이브러리 설치"
[ -x .venv/bin/pip ] || { rm -rf .venv; python3 -m venv .venv; }
.venv/bin/pip install -q --upgrade pip
.venv/bin/pip install -q -r requirements.txt

echo "[3/5] .env 준비"
[ -f .env ] || cp .env.example .env
sed -i 's/^APP_HOST=.*/APP_HOST=0.0.0.0/' .env
chmod 600 .env

echo "[4/5] 자동 시작 서비스 등록"
mkdir -p ~/.config/systemd/user
cat > ~/.config/systemd/user/img-panbyeol.service <<UNIT
[Unit]
Description=img.panbyeol image forensics web app
After=network-online.target

[Service]
WorkingDirectory=$APP_DIR
ExecStart=$APP_DIR/.venv/bin/python main.py
Restart=on-failure
RestartSec=3

[Install]
WantedBy=default.target
UNIT
sudo loginctl enable-linger "$USER"        # 로그아웃·재부팅 후에도 서비스 유지
systemctl --user daemon-reload
systemctl --user enable --now img-panbyeol.service

echo "[5/5] 방화벽: 내부망에서만 $PORT 포트 허용"
SUBNET="$(ip -o -f inet route show scope link | awk '{print $1}' | head -1)"
if sudo ufw status | grep -q "Status: active"; then
  sudo ufw allow from "$SUBNET" to any port "$PORT" proto tcp
fi

sleep 2
IP="$(hostname -I | awk '{print $1}')"
if curl -fsS -o /dev/null "http://127.0.0.1:$PORT/"; then
  echo "완료. 브라우저 주소창에 입력:  http://$IP:$PORT"
else
  echo "서버가 응답하지 않습니다. 로그 확인:  journalctl --user -u img-panbyeol -n 50"
  exit 1
fi
