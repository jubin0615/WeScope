# lab/ — 팀 실험 서버

We-Scope의 사이트 점검·로그 수집을 시험하는 **팀 VM 전용** 스크립트다. 남의 서버에는 절대 쓰지 않는다.

| 파일 | 하는 일 |
|---|---|
| `setup-vm.sh` | Ubuntu VM에 일부러 잘못 설정한 nginx 사이트를 만든다 (버전 표시, `/.env`·`/.git/HEAD` 공개, 폴더 목록, 보안 헤더·쿠키 속성 없음, 소스맵, 로그인 없는 `/admin`). 가짜 값만 넣는다 |

```bash
sudo WESCOPE_LAB=1 bash lab/setup-vm.sh
```

끝나면 출력된 `http://<VM IP>/`를 대시보드 **사이트 점검**에 등록하고 점검한다. 기대 결과: `live-version-exposed`, `live-exposed-file`(`/.env`·`/.git/HEAD`), `live-directory-listing`, `live-header-missing`, `live-cookie-flags`, `live-source-map`, `live-admin-path`, `live-https-redirect`.

2026-12-15 Ubuntu 22.04 VM(VMware, nginx 1.18)에서 위 8개 규칙이 모두 잡히고 오탐이 없는 것을 확인했다 (요청 22건). ufw가 켜져 있으면 스크립트가 80 포트를 연다.

공격 재현 스크립트(`attack.sh`)와 ModSecurity 설치는 S10에서 더한다.
