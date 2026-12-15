#!/usr/bin/env bash
# 팀 실험 VM(Ubuntu 22.04/24.04)에 일부러 취약한 사이트를 만든다: 잘못 설정한 nginx + 취약 앱(vuln_flask)을 돌릴 자리.
# 앱에는 원격 명령 실행 취약점이 있다: 팀 VM에서만 실행하고, ALLOW에는 시연하는 PC의 주소만 넣으세요.
#   sudo WESCOPE_LAB=1 ALLOW=192.168.152.0/24 bash lab/setup-vm.sh
# 앱 코드는 이 스크립트가 아니라 lab/deploy.sh로 올린다 (실제 배포처럼).
set -euo pipefail

if [[ "${WESCOPE_LAB:-}" != "1" ]]; then
  echo "팀 실험 VM에서만 실행하세요. 맞다면 WESCOPE_LAB=1 을 붙여 다시 실행하세요." >&2
  exit 1
fi
if [[ $EUID -ne 0 ]]; then
  echo "sudo로 실행하세요." >&2
  exit 1
fi
if [[ ! "${ALLOW:-}" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}/([0-9]+)$ || ${BASH_REMATCH[2]} -lt 16 ]]; then
  echo "사이트를 열어 줄 주소를 ALLOW에 넣으세요 (예: ALLOW=192.168.152.0/24, GCP는 내 IP/32). /16보다 넓게는 열지 않아요." >&2
  exit 1
fi

ROOT=/var/www/wescope-lab
HOME_DIR=/srv/wescope-lab
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq nginx gunicorn python3-flask python3-flask-cors python3-flask-login python3-flask-sqlalchemy \
  python3-jwt python3-requests

# ---- 1. 잘못 설정한 정적 파일 (사이트 점검 연습) ----
mkdir -p "$ROOT/uploads" "$ROOT/.git"
cat > "$ROOT/index.html" <<'HTML'
<!doctype html>
<html><head><title>We-Scope Lab</title><script src="/app.js"></script></head>
<body><h1>We-Scope 실험 사이트</h1></body></html>
HTML
# 가짜 값만 넣는다 (실제 키 형식이 아님)
printf 'DATABASE_URL=postgres://lab:lab-password@localhost/lab\nSECRET_KEY=lab-not-a-real-secret\n' > "$ROOT/.env"
printf 'ref: refs/heads/main\n' > "$ROOT/.git/HEAD"
printf 'console.log("lab");\n//# sourceMappingURL=app.js.map\n' > "$ROOT/app.js"
printf '{"version": 3, "sources": ["app.ts"], "mappings": "AAAA"}\n' > "$ROOT/app.js.map"
printf 'a.txt\n' > "$ROOT/uploads/a.txt"
printf '<!doctype html><title>Admin</title><p>관리 화면</p>\n' > "$ROOT/admin.html"
printf 'wescope-lab\n' > "$ROOT/wescope-lab.txt"      # attack.sh는 이 표시가 있는 서버에만 요청을 보낸다

# ---- 2. 취약 앱을 돌릴 자리 ----
mkdir -p "$HOME_DIR/app"
echo "$ALLOW" > "$HOME_DIR/allow"                      # cleanup-vm.sh가 방화벽 규칙을 되돌릴 때 쓴다
chown "${SUDO_USER:-root}:" "$HOME_DIR/app"           # 배포는 sudo 없이
cat > "$HOME_DIR/wsgi.py" <<'PY'
"""vuln_flask를 그대로 띄우는 데 필요한 것만: 작업 폴더, DB 표, 로그인 관리자. 취약점은 앱 코드에 있는 그대로다."""
import os
import sqlite3
import sys

os.chdir(os.environ["STATE_DIRECTORY"])
sys.path.insert(0, "/srv/wescope-lab/app")
from app import app as application
from flask_login import LoginManager
from models import db

application.config.update(SQLALCHEMY_DATABASE_URI=f"sqlite:///{os.getcwd()}/orders.sqlite3", SQLALCHEMY_TRACK_MODIFICATIONS=False)
db.init_app(application)
LoginManager(application).user_loader(lambda user_id: None)
with application.app_context():
    db.create_all()
with sqlite3.connect("shop.sqlite3") as shop:
    shop.execute("CREATE TABLE IF NOT EXISTS products (id INTEGER PRIMARY KEY, name TEXT, price INTEGER)")
    shop.execute("CREATE TABLE IF NOT EXISTS members (id INTEGER PRIMARY KEY, name TEXT, email TEXT)")
    if not shop.execute("SELECT COUNT(*) FROM products").fetchone()[0]:
        names = ("mouse", "keyboard", "monitor", "cable", "desk")
        shop.executemany("INSERT INTO products (name, price) VALUES (?, ?)", [(f"{n}-{i}", 1000 * i) for n in names for i in range(1, 5)])
        shop.executemany("INSERT INTO members (name, email) VALUES (?, ?)", [(f"lab{i}", f"lab{i}@example.com") for i in range(1, 301)])
PY
# 앱이 뚫려도 서버 밖으로 나가지 못하게 묶는다: 임시 사용자, 읽기 전용 시스템, 바깥 통신 차단(클라우드 메타데이터 주소 포함)
cat > /etc/systemd/system/wescope-lab.service <<'UNIT'
[Unit]
Description=We-Scope lab (intentionally vulnerable app)
After=network.target
StartLimitIntervalSec=0

[Service]
DynamicUser=yes
StateDirectory=wescope-lab
WorkingDirectory=/srv/wescope-lab
Environment=PYTHONDONTWRITEBYTECODE=1
ExecStart=/usr/bin/gunicorn --reload --workers 1 --threads 4 --timeout 30 --bind 127.0.0.1:8000 wsgi:application
Restart=always
RestartSec=2
ProtectHome=yes
PrivateDevices=yes
CapabilityBoundingSet=
InaccessiblePaths=/var/log
IPAddressDeny=any
IPAddressAllow=localhost
MemoryMax=300M
TasksMax=64

[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable -q wescope-lab
systemctl restart wescope-lab

# ---- 3. nginx ----
cat > /etc/nginx/sites-available/wescope-lab <<NGINX
# 일부러 잘못 설정함: 버전 표시, 숨김 파일 공개, 폴더 목록, 보안 헤더 없음, 쿠키 속성 없음
server {
    listen 80 default_server;
    allow 127.0.0.1;
    allow $ALLOW;
    deny all;
    root /var/www/wescope-lab;
    server_tokens on;
    location = / { add_header Set-Cookie "session=lab; Path=/"; try_files /index.html =404; }
    location = /admin { try_files /admin.html =404; }
    location /uploads/ { autoindex on; }
    location / { try_files \$uri @app; }
    location @app {
        proxy_pass http://127.0.0.1:8000;
        proxy_set_header Host \$host;
    }
}
NGINX
ln -sf /etc/nginx/sites-available/wescope-lab /etc/nginx/sites-enabled/wescope-lab
rm -f /etc/nginx/sites-enabled/default
nginx -t
systemctl reload nginx
# Ubuntu에서 ufw가 켜져 있으면 80 포트가 막혀 PC에서 닿지 않는다 (2026-12-15 VM에서 확인)
if command -v ufw >/dev/null && ufw status | grep -q "Status: active"; then
  ufw delete allow 80/tcp >/dev/null 2>&1 || true     # 예전 버전이 전체에 열어 둔 것
  ufw allow from "$ALLOW" to any port 80 proto tcp
fi

# ---- 4. 로그만 읽는 계정 (선택: WESCOPE_PUBKEY에 공개키 한 줄) ----
if [[ -n "${WESCOPE_PUBKEY:-}" ]]; then
  id wescope >/dev/null 2>&1 || useradd --create-home --shell /bin/bash wescope     # 비밀번호 없음 = 키로만 로그인, sudo 없음
  usermod -aG adm wescope
  install -d -m 700 -o wescope -g wescope /home/wescope/.ssh
  printf '%s\n' "$WESCOPE_PUBKEY" > /home/wescope/.ssh/authorized_keys
  chown wescope: /home/wescope/.ssh/authorized_keys
  chmod 600 /home/wescope/.ssh/authorized_keys
fi

IP=$(hostname -I | awk '{print $1}')
echo "준비됐어요. 다음: PC에서 lab/deploy.sh로 앱을 올리고, 대시보드 > 사이트 점검에 http://$IP/ 를 등록하세요."
echo "치우기: sudo bash lab/cleanup-vm.sh"
