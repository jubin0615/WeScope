#!/usr/bin/env bash
# 강화 모드: nginx에 ModSecurity v3 + OWASP CRS를 탐지만(DetectionOnly) 켠다. 요청을 막지 않고 기록만 한다.
#   sudo WESCOPE_LAB=1 bash lab/modsec.sh on     (off로 되돌린다)
set -euo pipefail
[[ "${WESCOPE_LAB:-}" == "1" && $EUID -eq 0 ]] || { echo "팀 실험 VM에서 sudo WESCOPE_LAB=1 로 실행하세요." >&2; exit 1; }

CONF=/etc/nginx/conf.d/wescope-modsec.conf
if [[ "${1:-}" == "off" ]]; then
  rm -f "$CONF"
  nginx -t && systemctl restart nginx
  echo "껐어요."
  exit 0
fi
[[ "${1:-}" == "on" ]] || { sed -n '3p' "$0" >&2; exit 1; }

export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
if apt-cache show libnginx-mod-http-modsecurity >/dev/null 2>&1; then
  apt-get install -y -qq libnginx-mod-http-modsecurity modsecurity-crs       # Ubuntu 24.04부터 패키지가 있다
elif [[ ! -f /usr/lib/nginx/modules/wescope_modsecurity.so ]]; then
  # Ubuntu 22.04에는 nginx용 패키지가 없다: 깔려 있는 nginx와 같은 버전의 소스로 연결 모듈만 빌드한다 (해시 확인)
  version=$(nginx -v 2>&1 | sed -E 's|.*nginx/([0-9.]+).*|\1|')
  [[ "$version" == "1.18.0" ]] || { echo "nginx $version 용 소스 해시를 몰라요. 이 스크립트는 Ubuntu 22.04의 1.18.0만 빌드해요." >&2; exit 1; }
  apt-get install -y -qq build-essential curl libmodsecurity-dev modsecurity-crs libpcre3-dev zlib1g-dev
  build=$(mktemp -d)
  trap 'rm -rf "$build"' EXIT
  cd "$build"
  curl -fsSLO https://nginx.org/download/nginx-1.18.0.tar.gz
  curl -fsSLO https://github.com/owasp-modsecurity/ModSecurity-nginx/releases/download/v1.0.3/modsecurity-nginx-v1.0.3.tar.gz
  sha256sum -c - <<'SUMS'
4c373e7ab5bf91d34a4f11a0c9496561061ba5eee6020db272a17a7228d35f99  nginx-1.18.0.tar.gz
ae811c7208ac029cb7a99d6f63e03d3971797607517187f47620df39c1f78add  modsecurity-nginx-v1.0.3.tar.gz
SUMS
  tar xzf nginx-1.18.0.tar.gz
  tar xzf modsecurity-nginx-v1.0.3.tar.gz
  (cd nginx-1.18.0 && ./configure --with-compat --add-dynamic-module=../modsecurity-nginx-v1.0.3 && make -j"$(nproc)" modules) > build.log 2>&1 \
    || { tail -20 build.log >&2; exit 1; }
  install -m 644 nginx-1.18.0/objs/ngx_http_modsecurity_module.so /usr/lib/nginx/modules/wescope_modsecurity.so
  echo 'load_module modules/wescope_modsecurity.so;' > /etc/nginx/modules-enabled/90-wescope-modsec.conf
fi

# audit 로그는 nginx 로그 폴더 밖에 둔다: ModSecurity는 교체돼도 파일을 다시 열지 않아 copytruncate로 돌린다
install -d -m 750 -o root -g adm /var/log/modsec
[[ -f /var/log/modsec/audit.log ]] || install -m 640 -o www-data -g adm /dev/null /var/log/modsec/audit.log
cat > /etc/logrotate.d/wescope-modsec <<'ROTATE'
/var/log/modsec/audit.log {
    daily
    rotate 7
    missingok
    notifempty
    compress
    delaycompress
    copytruncate
}
ROTATE

cat > /etc/nginx/wescope-modsec.conf <<'MODSEC'
SecRuleEngine DetectionOnly
SecRequestBodyAccess On
SecRequestBodyLimit 1048576
SecRequestBodyNoFilesLimit 131072
SecRequestBodyLimitAction ProcessPartial
SecResponseBodyAccess Off
SecRule REQUEST_HEADERS:Content-Type "^application/json" "id:200001,phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=JSON"
SecAuditEngine RelevantOnly
SecAuditLogFormat JSON
SecAuditLogType Serial
SecAuditLog /var/log/modsec/audit.log
# A 기본 · B 요청 헤더 · H 걸린 규칙 · Z 끝. C(요청 본문)·E(응답 본문)는 비밀번호가 남으므로 넣지 않는다
SecAuditLogParts ABHZ
Include /etc/modsecurity/crs/crs-setup.conf
Include /usr/share/modsecurity-crs/rules/*.conf
# 실험 VM은 도메인 없이 IP로 열어 모든 요청이 이 규칙에 걸린다 (잡음이라 뺀다)
SecRuleRemoveById 920350
MODSEC
printf 'modsecurity on;\nmodsecurity_rules_file /etc/nginx/wescope-modsec.conf;\n' > "$CONF"
nginx -t
systemctl restart nginx
echo "켰어요. 대시보드 > 로그 관제의 로그 파일에 이 줄을 더하세요: modsec /var/log/modsec/audit.log"
