# 선택한 쿠키 경고만 고치는 시연

[두 수정안의 재검사 결과](selected-fix.html)를 브라우저에서 연다. 한 화면에서 두 사본의 diff와 세 경고의 판정을 나란히 볼 수 있다. HTML에는 실제 검증 결과가 저장돼 있어 로그인이나 네트워크 연결이 필요 없다.

**멘토링에서 보여 줄 장면**  
“개발자가 8행과 10행을 골랐습니다. A는 고르지 않은 9행을 유지해서 검증됐습니다. B도 같은 두 경고를 해결했지만, 9행까지 바꿨기 때문에 WeScope가 그 위치를 표시하고 검토를 요청합니다.”

## 실제 대시보드에서 재현하기

WeScope를 설치한 개발 환경에서 저장소 루트를 기준으로 실행한다.

```sh
sample_dir=$(mktemp -d)
python bench/demo_selected_fix.py --sample > "$sample_dir/app.py"
printf '%s\n' "$sample_dir"
wescope
```

1. 대시보드에서 출력된 폴더를 연결한다. 샘플 앱은 실행할 필요가 없다.
2. 쿠키 보호 설정 경고의 **위치 선택**을 연다. 9행 `SameSite`의 선택을 해제하고 8행 `HttpOnly`와 10행 `Secure`를 남긴다.
3. ChatGPT가 연결된 경우 **선택 2곳 · 수정안 만들기**를 누른다. **수정안** 탭에서 요청한 위치, 사본 정적 재검사, diff를 확인한다. 실제 모델이 제시하는 diff는 실행마다 달라질 수 있다. 9행까지 수정한 경우의 판정은 저장된 HTML에서 항상 확인할 수 있다.

## 결과 파일과 테스트 다시 만들기

```sh
python bench/demo_selected_fix.py
python -m pytest -q tests/test_llm/test_selected_verify.py tests/test_server.py -k 'fs21 or fs07 or fix_api'
node --test tests/web/test_dashboard_ui.cjs
```

재현 스크립트는 실제 FaultShop 파일에서 사용한 설정과 줄 번호를 옮긴 축소 표본에 미리 작성한 diff 두 개를 적용한다. 사본의 Python 문법과 쿠키 설정 경고만 검사하며 ChatGPT 호출, 로그인 동작, 서버 응답, 다른 저장소 연동은 포함하지 않는다.
