# lab/ — 팀 실험 서버

We-Scope의 사이트 점검·로그 관제·코드 연결을 시험하는 **팀 VM 전용** 스크립트다. 일부러 취약하게 만든 사이트와 앱을 띄우고, 팀 소유 서버에만 시연 공격을 보낸다. **남의 서버에는 절대 쓰지 않는다.** 패키지에는 들어가지 않는다.

| 파일 | 하는 일 |
|---|---|
| `setup-vm.sh` | 잘못 설정한 nginx + 취약 앱(vuln_flask)을 돌릴 자리를 만든다. 앱은 격리해서(systemd `DynamicUser`, 읽기 전용, 바깥 통신 차단) 띄우고, 사이트는 `ALLOW`에 적은 주소에만 연다. 가짜 값만 넣는다 |
| `deploy.sh` | 내 PC의 취약 앱(git 저장소)을 VM에 올린다. 커밋된 내용만, `REVISION`에 커밋 해시를 남긴다 (배포 커밋 읽기 확인용) |
| `modsec.sh on\|off` | 강화 모드: ModSecurity v3 + OWASP CRS를 탐지만(DetectionOnly) 모드로 켠다/끈다. 22.04는 소스로 연결 모듈만 빌드(해시 확인), 24.04는 패키지 |
| `attack.sh` | 시연 공격 트래픽. 대상이 사설 IP(또는 `targets.txt`)이고 setup 표시 파일이 있어야 보낸다. 깊은 SQLi는 sqlmap에 맡긴다 |
| `cleanup-vm.sh` | setup·modsec가 만든 것을 되돌린다 (apt 패키지는 남긴다) |

## 1. 사이트 점검만 (앱 없이)

```bash
sudo WESCOPE_LAB=1 ALLOW=192.168.152.0/24 bash lab/setup-vm.sh
```

끝나면 출력된 `http://<VM IP>/`를 대시보드 **사이트 점검**에 등록한다. 기대: `live-version-exposed`, `live-exposed-file`(`/.env`·`/.git/HEAD`), `live-directory-listing`, `live-header-missing`, `live-cookie-flags`, `live-source-map`, `live-admin-path`, `live-https-redirect`.

2026-12-15 Ubuntu 22.04 VM(VMware, nginx 1.18)에서 위 8개가 모두 잡히고 오탐이 없는 것을 확인했다(요청 22건).

## 2. 공격 → 알림 → 코드 (시연 핵심)

```bash
bash lab/deploy.sh ~/vuln_shop jubin@<VM> -i ~/.ssh/wescope_lab   # 취약 앱 배포 (tests/fixtures/vuln_flask를 git 저장소로)
bash lab/attack.sh http://<VM>                                   # 공격 (scan sqli xss path cmd login 전부)
```

대시보드에서 [로그 가져오기] → `log-sqli-attempt`·`log-path-traversal`·`log-cmd-injection`·`log-scanner-probe`·`log-brute-force-login` 알림이 뜨고, 각 알림이 `app.py`의 해당 라우트·코드 발견과 이어진다.

2026-12-15 Ubuntu 22.04 VM에서 위 흐름을 확인했다. 공격 알림이 정확한 라우트·코드로 이어졌다: `/ping`→`inject-command`(app.py:69), `/files`→`inject-path`(app.py:75), `/search`→`inject-sql`(app.py:36), `/login`→기본 계정(app.py:97). 라우트가 있는 요청은 모두 맞는 핸들러에 붙었고, `int`만 받는 `/orders/<int:id>`에 SQL 문자열을 보낸 요청은 붙지 않았다(405/비매칭이 맞다). `/ping`·`/files`는 공격 뒤 500이 나 `suspected_success`로, 응답 크기가 평소와 같은 `/search`는 `attempt`로 판정됐다.

## 3. 강화 모드 (POST 본문까지)

```bash
sudo WESCOPE_LAB=1 bash lab/modsec.sh on                         # 탐지만 모드로 켠다
# 대시보드 로그 파일에 추가:  modsec /var/log/modsec/audit.log
bash lab/attack.sh http://<VM> login                            # 로그인 본문 주입
```

`login` 단계는 본문 SQL 주입 1건과 무차별 대입 12건을 보낸다. 본문 주입은 접근 로그에 안 남아 끈 상태에선 `modsec-sqli`가 0건이고, ModSecurity를 켜면 잡힌다 (무차별 대입은 양쪽 모두 `log-brute-force-login`으로 보인다). 끈 상태/켠 상태의 응답 시간·메모리는 [여기](#강화-모드-측정)에 적는다.

2026-12-15 Ubuntu 22.04 VM에서 확인했다. nginx 1.18.0용 연결 모듈을 `modsec.sh`가 소스로 빌드해(해시 확인) 탐지만 모드로 켰고, 사이트는 막히지 않고 그대로 200을 응답했다. 본문 SQL 주입(`username=admin' OR '1'='1`)은 접근 로그에는 안 남고 ModSecurity audit log에 CRS 942100(libinjection)으로 기록돼, We-Scope가 `modsec-sqli`(POST /login → app.py:92) 알림을 만들었다. 무차별 대입 12건은 CRS를 건드리지 않아 audit log에는 안 남고 접근 로그 쪽 `log-brute-force-login`으로만 보였다.

## 4. 치우기

```bash
sudo bash lab/cleanup-vm.sh
```

---

## 강화 모드 측정

e2-micro(1GB) 판단 근거. 실험 VM에서 `modsec.sh on` 전후로 잰다 (아직 미측정):

| | 응답 시간 (ab -n 1000 -c 10) | 메모리 (nginx RSS) |
|---|---|---|
| ModSecurity off | | |
| ModSecurity on (CRS, 탐지만) | | |
