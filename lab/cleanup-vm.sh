#!/usr/bin/env bash
# setup-vm.sh·modsec.sh가 만든 것을 치운다 (apt로 깐 패키지는 남긴다).
set -uo pipefail
[[ $EUID -eq 0 ]] || { echo "sudo로 실행하세요." >&2; exit 1; }
allow=$(cat /srv/wescope-lab/allow 2>/dev/null)
systemctl disable --now wescope-lab 2>/dev/null
rm -f /etc/systemd/system/wescope-lab.service /etc/nginx/sites-enabled/wescope-lab /etc/nginx/sites-available/wescope-lab \
  /etc/nginx/conf.d/wescope-modsec.conf /etc/nginx/wescope-modsec.conf /etc/nginx/modules-enabled/90-wescope-modsec.conf \
  /usr/lib/nginx/modules/wescope_modsecurity.so /etc/logrotate.d/wescope-modsec
rm -rf /var/www/wescope-lab /srv/wescope-lab /var/lib/private/wescope-lab /var/lib/wescope-lab /var/log/modsec
systemctl daemon-reload
nginx -t && systemctl reload nginx
if [[ -n "$allow" ]] && command -v ufw >/dev/null; then
  ufw delete allow from "$allow" to any port 80 proto tcp      # setup-vm.sh가 연 것만 닫는다
fi
echo "치웠어요. 로그 전용 계정을 만들었다면: sudo deluser --remove-home wescope"
