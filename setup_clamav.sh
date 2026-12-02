#!/usr/bin/env bash
# ClamAV(백신 엔진)를 설치하고 img.panbyeol에 연결한다.
#   실행(서버에 SSH 접속한 뒤):  bash ~/img.panbyeol/setup_clamav.sh
set -euo pipefail
cd "$(dirname "$(readlink -f "$0")")"
SOCK=/var/run/clamav/clamd.ctl

echo "[1/4] ClamAV 설치 (sudo)"
sudo apt-get install -y clamav-daemon clamav-freshclam

echo "[2/4] 백신 시그니처 내려받기 (몇 분 걸릴 수 있음)"
sudo systemctl stop clamav-freshclam || true
sudo freshclam || echo "  (freshclam 경고는 무시해도 됩니다. 이미 최신이거나 서비스가 내려받는 중입니다.)"
sudo systemctl enable --now clamav-freshclam

echo "[3/4] clamd 시작"
sudo systemctl enable clamav-daemon
sudo systemctl restart clamav-daemon
for i in $(seq 1 90); do [ -S "$SOCK" ] && break; sleep 2; done
[ -S "$SOCK" ] || { echo "clamd 소켓이 생기지 않았습니다. 확인: sudo journalctl -u clamav-daemon -n 30"; exit 1; }

echo "[4/4] img.panbyeol에 연결"
[ -f .env ] || cp .env.example .env
if grep -q '^CLAMAV_SOCKET=' .env; then sed -i "s|^CLAMAV_SOCKET=.*|CLAMAV_SOCKET=$SOCK|" .env; else echo "CLAMAV_SOCKET=$SOCK" >> .env; fi
systemctl --user restart img-panbyeol
sleep 3
.venv/bin/python -c "
from scanner import clamav_scanner
r = clamav_scanner.ping()
print('ClamAV 연결 성공:' if r['ok'] else 'ClamAV 연결 실패:', r['detail'])
raise SystemExit(0 if r['ok'] else 1)"
echo "완료. 브라우저에서 이미지를 다시 검사해 보세요."
