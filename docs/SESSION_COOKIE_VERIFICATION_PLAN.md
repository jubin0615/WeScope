# Flask 세션 쿠키 정적분석 개선 계획

## 이번 작업의 목표

WeScope가 Flask 앱의 `SESSION_COOKIE_SECURE`와 `SESSION_COOKIE_HTTPONLY` 설정에서 명시적으로 꺼진 속성을 각각 찾아 파일과 줄을 표시한다. 같은 설정을 다른 방식으로 작성해도 결과가 같아야 하며, 앱과 무관한 딕셔너리는 경고하지 않아야 한다. 이번 작업은 WeScope 저장소에서 마친다.

## 문제와 완료 기준

아래 수치는 두 속성을 대상으로 한 `config-cookie-flags` 경고 수다. WeScope `41b0a9e`와 변경 후 작업본에서 동일한 네 Flask 표본을 각각 검사했다.

| 설정 사례 | 기존 경고 | 변경 후 경고 |
|---|---:|---:|
| 실제 앱에서 두 속성을 각각 직접 `False`로 대입 | 2 | 2 |
| 같은 앱에서 `app.config.from_mapping(...)`으로 두 속성을 `False`로 지정 | 0 | 2 |
| 실제 앱에서 두 속성을 모두 `True`로 대입 | 0 | 0 |
| 실제 앱의 두 속성은 모두 `True`이고 별개 딕셔너리에서만 같은 이름을 `False`로 지정 | 1 | 0 |

1. 경고 개수와 함께 속성 이름과 소스 위치를 확인한다. 한 줄에 두 속성을 썼을 때도 결과에서 각각 구분할 수 있어야 한다.
2. [Python 설정 분석기](../src/wescope/analyzers/config.py)가 실제 Flask 앱의 설정 변경을 식별하도록 개선한다. 직접 대입과 키워드 인자, 리터럴 딕셔너리를 쓰는 `config.update()` 및 `config.from_mapping()` 사례를 함께 시험한다. 실행 시 결정되는 값은 코드를 실행하거나 속성값을 추측해 경고하지 않는다. 경고가 없다는 결과만으로 배포 설정이 안전하다고 보장하지 않는다.
3. 두 속성 중 하나만 꺼진 표본과 정상 대조 표본을 포함한다. [FaultShop FS-21](../bench/results/faultshop.compare.md)의 기존 두 설정도 계속 탐지하는지 확인한다. [정답지](../bench/truth/faultshop.yml)에서 FS-21은 `app.py` 8·10행이며, 같은 규칙이 탐지한 9행의 `SameSite`는 별도 사례 FS-07이다. 원본을 다시 검사한 결과와 동일 유형의 축소 표본 결과는 구분해 기록한다.
4. 기존 분석기 테스트와 함께 실행해 Flask 외의 기존 쿠키 설정 검사에 영향이 없는지 확인한다. 자동 PR, 위험점수 개편, 운영 서버 점검은 이번 완료 기준에서 제외한다.

## 구현 및 검증 결과

Flask import와 같은 파일에서 만든 앱, `current_app`, 이들에서 가져온 설정 변수의 대입을 추적한다. 한 줄에서 두 속성이 발견돼도 대시보드 위치와 수정 요청에 각 설정 이름이 표시된다. 실행할 때 결정되는 값이 명시된 경우 설정 분석기는 부분 점검 사유를 남긴다. 해당 파일과 속성에 대한 이전 경고도 다음 검사에서 확인 불가로 남긴다.

[벤치마크에 지정된 FaultShop 소스](https://github.com/CesarBeltran/faultshop/blob/a5bc2aafa18bc12813f1849cd8b012a7aee70632/app.py)의 `app.py`를 가져와 WeScope로 검사했다. 별도 사본에서 8행과 10행의 `False`만 `True`로 바꾼 뒤 같은 검사를 반복했다.

| 소스 위치 | 정답 항목 | 원본 검사 | 수정 사본 재검사 |
|---|---|---|---|
| `app.py` 8행 | FS-21 · HttpOnly | 경고 1건 | 해결 |
| `app.py` 9행 | FS-07 · SameSite | 경고 1건 | 기존 경고 유지 |
| `app.py` 10행 | FS-21 · Secure | 경고 1건 | 해결 |

검사 대상은 이 파일 한 개다. Flask 앱과 브라우저를 실행하지 않았으며, 경고가 사라졌다는 결과는 코드에서 확인한 내용만 뜻한다. 다른 모듈에서 만든 앱을 import하는 구조, 외부 설정 파일의 내용, 설정이 여러 번 바뀐 뒤의 최종 운영값은 이번 검사로 보장하지 않는다.

회귀 테스트는 다음 명령으로 실행할 수 있다.

```shell
python -m pytest -q tests/test_flask_cookie_config.py tests/test_flask_cookie_history.py
node --test tests/web/test_dashboard_ui.cjs
```

## 연동 보류

Security_Agent 연동과 로그인 실행 검증은 보류한다. 이번 검증 범위는 WeScope의 정적분석까지다.
