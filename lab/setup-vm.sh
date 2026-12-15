#!/usr/bin/env bash
# 팀 실험 VM(Ubuntu 22.04/24.04)에 사이트 점검 연습용 nginx 사이트를 만든다.
# 일부러 잘못 설정한 사이트다: 팀 VM에서만 실행하고, 공개 인터넷에 오래 열어 두지 마세요.
#   sudo WESCOPE_LAB=1 bash lab/setup-vm.sh
set -euo pipefail

if [[ "${WESCOPE_LAB:-}" != "1" ]]; then
  echo "팀 실험 VM에서만 실행하세요. 맞다면 WESCOPE_LAB=1 을 붙여 다시 실행하세요." >&2
  exit 1
fi
if [[ $EUID -ne 0 ]]; then
  echo "sudo로 실행하세요." >&2
  exit 1
fi

ROOT=/var/www/wescope-lab
apt-get update -qq
apt-get install -y -qq nginx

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

cat > /etc/nginx/sites-available/wescope-lab <<'NGINX'
# 일부러 잘못 설정함: 버전 표시, 숨김 파일 공개, 폴더 목록, 보안 헤더 없음, 쿠키 속성 없음
server {
    listen 80 default_server;
    root /var/www/wescope-lab;
    server_tokens on;
    location = / { add_header Set-Cookie "session=lab; Path=/"; try_files /index.html =404; }
    location = /admin { try_files /admin.html =404; }
    location /uploads/ { autoindex on; }
}
NGINX
ln -sf /etc/nginx/sites-available/wescope-lab /etc/nginx/sites-enabled/wescope-lab
rm -f /etc/nginx/sites-enabled/default
nginx -t
systemctl reload nginx
# Ubuntu에서 ufw가 켜져 있으면 80 포트가 막혀 PC에서 닿지 않는다 (2026-12-15 VM에서 확인)
if command -v ufw >/dev/null && ufw status | grep -q "Status: active"; then
  ufw allow 80/tcp
fi

IP=$(hostname -I | awk '{print $1}')
echo "준비됐어요. We-Scope 대시보드 > 사이트 점검에 http://$IP/ 를 등록하세요."
echo "치우기: sudo rm -rf $ROOT /etc/nginx/sites-enabled/wescope-lab && sudo systemctl reload nginx && sudo ufw delete allow 80/tcp"
