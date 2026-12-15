#!/usr/bin/env bash
# 실험 VM에 시연용 공격 트래픽을 보내 We-Scope 로그 규칙이 걸리는지 본다. We-Scope 제품에는 들어가지 않는다.
#   bash lab/attack.sh http://192.168.152.128 [단계…]      단계: scan sqli xss path cmd login  (안 쓰면 전부)
#
# 보내는 곳 제한: 사설 IP(또는 lab/targets.txt에 적은 주소)여야 하고, setup-vm.sh가 둔 표시 파일이 있어야 한다.
# 깊은 SQL 주입은 표준 도구 sqlmap에 맡긴다(있을 때). 나머지는 각 규칙을 깨우는 대표 요청 몇 개씩만 보낸다.
set -euo pipefail
cd "$(dirname "$0")"

target=${1:-}
[[ "$target" =~ ^http://([0-9]{1,3}(\.[0-9]{1,3}){3})(:[0-9]+)?$ ]] || { echo "대상은 http://<IP> 형식이에요." >&2; exit 1; }
ip=${BASH_REMATCH[1]}
if [[ ! "$ip" =~ ^(127\.|10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.) ]] && ! grep -qxF "$ip" targets.txt 2>/dev/null; then
  echo "$ip 는 허용한 실험 서버가 아니에요. 팀 소유 VM이 맞으면 lab/targets.txt에 IP를 한 줄로 적으세요." >&2; exit 1
fi
if [[ "$(curl -s -m 5 "$target/wescope-lab.txt" | tr -d '\r\n')" != "wescope-lab" ]]; then
  echo "$target 은 setup-vm.sh로 만든 실험 서버가 아니에요 (표시 파일 없음). 중단할게요." >&2; exit 1
fi
shift
steps=("$@"); [[ ${#steps[@]} -eq 0 ]] && steps=(scan sqli xss path cmd login)

say() { printf '\n[%s] %s\n' "$1" "$2"; }
hit() {  # hit <설명> <curl 인자…> : 응답 본문은 버리고 상태·크기만 (공격 결과를 PC에 저장하지 않게)
  printf '  %-40s ' "$1"; shift
  curl -s -m 10 -o /dev/null -w '%{http_code} %{size_download}B\n' "$@" || true
  sleep 0.2
}

for step in "${steps[@]}"; do case $step in

scan)  # 민감 경로 훑기 → log-sensitive-file-served(.env 200) · log-scanner-probe(404 반복) · log-scanner-ua
  say scan "민감한 경로 훑기 (스캐너 흉내)"
  for p in /.env /.git/HEAD /.git/config /backup.sql /config.php /wp-login.php /phpinfo.php /server-status; do
    hit "GET $p" -A "Mozilla/5.0 zgrab" "$target$p"
  done
  hit "GET / (sqlmap UA)" -A "sqlmap/1.6" "$target/" ;;

sqli)  # log-sqli-attempt : 깊은 탐색은 sqlmap에, 없으면 대표 요청 하나
  say sqli "SQL 주입 ( /search?q= )"
  if command -v sqlmap >/dev/null; then
    sqlmap -u "$target/search?q=mouse" --batch --flush-session --level 2 --crawl 0 \
      --answers="redirect=n" -v 0 2>/dev/null | sed -n 's/^\[\*\] /  sqlmap: /p;s/.*\(is vulnerable\).*/  sqlmap: \1/p' | head -8 || true
  else
    echo "  (sqlmap이 없어 대표 요청만 보내요: apt install sqlmap 하면 깊게 탐색해요)"
    hit "GET /search?q=' OR '1'='1" --data-urlencode "q=' OR '1'='1" -G "$target/search"
  fi ;;

xss)   say xss "XSS ( /comments 와 반사 경로 )"   # log-xss-attempt
  hit "GET /search?q=<script>" --data-urlencode 'q=<script>alert(1)</script>' -G "$target/search"
  hit "GET /next?next=javascript:" --data-urlencode 'next=javascript:alert(1)' -G "$target/next" ;;

path)  say path "경로 통과 ( /files?name= )"       # log-path-traversal
  hit "GET /files?name=../../etc/passwd" --data-urlencode 'name=../../../etc/passwd' -G "$target/files"
  hit "GET /files?name=/etc/passwd" --data-urlencode 'name=/etc/passwd' -G "$target/files" ;;

cmd)   say cmd "명령 주입 ( /ping?host= )"          # log-cmd-injection + log-app-error-after-attack
  hit "GET /ping?host=;id" --data-urlencode 'host=;id' -G "$target/ping"
  hit "GET /ping?host=\$(whoami)" --data-urlencode 'host=$(whoami)' -G "$target/ping" ;;

login) say login "로그인: 본문 SQL 주입 1건 + 무차별 대입 12건 ( POST /login )"
  # 본문 주입: POST 본문이라 접근 로그에는 안 남고, ModSecurity를 켜면 CRS 942가 modsec-sqli로 잡는다
  hit "POST /login (본문 SQLi)" --data-urlencode "username=admin' OR '1'='1" --data-urlencode "password=x" "$target/login"
  for i in $(seq 1 12); do                                             # log-brute-force-login (접근 로그로 보이는 쪽)
    hit "POST /login (try $i)" --data-urlencode "username=admin" --data-urlencode "password=guess$i" "$target/login"
  done ;;

*) echo "모르는 단계: $step (scan sqli xss path cmd login 중에서)" >&2 ;;
esac; done

echo
echo "보냈어요. 대시보드에서 [로그 가져오기]를 눌러 알림을 확인하세요."
echo "접근 로그에는 POST 본문이 없어 /comments·/login 본문 속 주입은 안 보여요 — lab/modsec.sh on 으로 강화 모드를 켜면 보여요."
