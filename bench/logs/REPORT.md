# 로그 탐지 벤치마크 — CSIC 2010

공개 HTTP 데이터셋으로 We-Scope **로그 탐지 규칙**의 탐지율·오탐률을 잰다. 코드 검사 벤치([../REPORT.md](../REPORT.md))와 별개다.

## 1. 데이터셋

[HTTP DATASET CSIC 2010](https://www.tic.itefi.csic.es/dataset/) — 스페인 CSIC(Information Security Institute)이 WAF 시험용으로 공개한 데이터셋. e-커머스 웹앱(Tomcat, 스페인어)에 자동 생성한 요청으로, 정상 36,000건과 공격 25,000건 이상을 정상/공격으로 라벨링했다. 공격은 SQL 주입·버퍼 오버플로·정보 수집·파일 노출·CRLF 주입·XSS·SSI·파라미터 변조 등이고, 세 종류로 나뉜다: ① **정적**(숨은/없는 자원 요청) ② **동적**(인자 변조: SQLi·XSS·CRLF…) ③ **의도치 않은 비정상**(악의는 없지만 형식이 어긋난 요청, 예: 숫자여야 할 전화번호에 글자).

| 파일 | 내용 |
|---|---|
| `normalTrafficTraining.txt` | 정상 36,000건 (학습용) |
| `normalTrafficTest.txt` | 정상 36,000건 (시험용) |
| `anomalousTrafficTest.txt` | 공격 25,065건 |

**라이선스:** 데이터셋 페이지에 명시된 라이선스는 없다. "공개적으로 이용 가능한 WAF 시험용 데이터셋"으로 공개됐고 다수 논문에서 쓰였다. 상업적 재배포가 아니라 연구·시험 목적이라는 전제로 쓴다. 출처는 위 페이지, 저자는 Carmen Torrano-Giménez, Alejandro Pérez-Villegas, Gonzalo Álvarez.

**데이터는 저장소에 넣지 않는다.** 원본에 ASCII 밖 문자와 공격 문자열이 그대로 들어 있어 커밋하지 않는다. 받는 사람이 위 페이지(또는 공개 미러)에서 세 파일을 내려받아 한 폴더에 둔다.

## 2. 돌리는 법

```bash
python bench/logs/csic.py <세 파일이 있는 폴더>      # → bench/logs/csic.json
```

요청 원문을 nginx combined 접근 로그 한 줄로 바꿔서, **제품과 똑같은 길**(`logs/parse.access` → Sigma 규칙)로 흘려 넣는다. 응답(상태·크기)은 데이터에 없어 200·0으로 두므로, 이 벤치는 **탐지(규칙에 걸리는가)**만 재고 판정(`suspected_success`)은 재지 않는다. 변환은 `tests/test_bench_logs.py`가 지킨다.

## 3. 관제 범위 — 접근 로그로 볼 수 있는 것

CSIC 공격의 상당수는 **POST 본문**에 페이로드를 둔다. 접근 로그에는 본문이 없으므로 We-Scope가 **접근 로그만으로는 구조적으로 못 본다**. 이것이 한계가 아니라 사실임을 그대로 보이려고, 벤치는 요청을 세 묶음으로 나눠 센다.

- `all` — 전체
- `get` / `post` — 메서드별 (POST 본문 공격이 접근 로그에서 안 걸리는 것을 수치로)
- `new_path` — 정상 트래픽에 없던 경로 (정적 공격은 주로 여기)
- `detected_if_body_visible` — 본문이 쿼리에 보였다면 걸렸을 상한 (= ModSecurity 강화 모드로 넓히면 닿는 범위)

`anomalous`의 `detected`와 `normal`의 `detected`(=오탐)를 함께 본다. 정상 트래픽에서 나오는 알림이 오탐 지표다.

## 4. 측정값

| 지표 | 값 | 비고 |
|---|---|---|
| 하루치 로그(10만 줄) 가져오기·탐지 | **9.4초** / 16.8MB (3회차) | 목표 30초 이내 ✅. 네트워크 없이 로컬 파일, Python 3.13, VMware Ubuntu 급 1코어 기준 |
| 탐지율 (접근 로그만) | *데이터셋 내려받아 측정 예정* | §3의 `all`·`post`·`new_path`로 나눠 기록 |
| 오탐 (정상 36k) | *측정 예정* | 정상 트래픽에서 나온 알림 수 |
| 강화 모드 상한 | *측정 예정* | `detected_if_body_visible` |

> 탐지율·오탐은 데이터셋을 받아 `csic.py`를 한 번 돌린 뒤 이 표를 채운다. 속도는 합성 요청(대표 1종 10만 줄)으로 이미 쟀고, 데이터셋 유무와 무관하다.

## 5. ModSecurity 강화 모드 (실험 VM)

접근 로그가 못 보는 POST 본문 공격을, ModSecurity + OWASP CRS(탐지만 모드)를 켜면 보는 것을 실험 VM에서 확인한다.

1. `sudo WESCOPE_LAB=1 bash lab/modsec.sh on` — nginx에 ModSecurity를 탐지만 모드로 켠다 (요청을 막지 않고 기록만).
2. 대시보드 로그 파일에 `modsec /var/log/modsec/audit.log`를 더한다.
3. `bash lab/attack.sh http://<VM> login` — 로그인 본문 SQL 주입 1건(+무차별 대입 12건). 본문 주입은 접근 로그에 안 남아 `modsec-sqli`가 0건 → ModSecurity를 켜면 audit log에 `modsec-sqli` 알림.
4. CRS를 켠 상태와 끈 상태의 응답 시간·메모리를 재서 [../../lab/README.md](../../lab/README.md)에 기록한다 (e2-micro 1GB에서 되는지 판단 근거).
