"""첫 화면 판단(프로젝트 유무·마지막 프로젝트·진행 중인 스캔), 화면이 붙이는 분류 이름, 전역 설정."""
from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, StrictBool, StrictInt

from wescope.server.watch import news
from wescope.store import config, history
from wescope.taxonomy import catalog

router = APIRouter(prefix="/api")


class SettingsIn(BaseModel):
    theme: str | None = None
    auto_watch: StrictBool | None = None
    watch_minutes: StrictInt | None = None
    character: StrictBool | None = None


@router.get("/state")
def state(request: Request):
    repos = history.list_repos()
    jobs = request.app.state.jobs
    current = jobs.current
    return {
        "repos": len(repos),
        "last_repo": history.last_scanned_repo() or (repos[-1]["id"] if repos else None),
        "running": jobs.snapshot(current)[1] if current else None,
        "latest_scan": history.latest_scan_id(),   # 바뀌면 화면이 목록·결과를 다시 읽는다 (커밋 자동 검사 등)
        "pulls": history.pulls_marker(),           # 바뀌면 로그를 새로 가져온 것 (알림·타임라인을 다시 읽는다)
        "news": news(jobs),                        # 관제 캐릭터가 말할 것
    }


@router.get("/catalog")
def names():
    """결과 JSON은 코드값만 가진다. 화면은 이 이름을 붙인다 (DASHBOARD.md §8-1).
    rules: 설정 창의 꺼 둔 규칙 이름 + 상세의 공식 근거(ASVS 항목·CWE Top 25 순위)."""
    std = catalog.standards()
    return {"owasp": [{"code": o["code"], "name": o["name"], "name_ko": o["name_ko"]} for o in catalog.owasp_top10()],
            "rules": [{"id": r["id"], "tech_name_ko": r["tech_name_ko"], "asvs": r["asvs"], "top25": r["top25"]}
                      for r in catalog.rules().values()],
            "standards": {"asvs_version": std["asvs_version"], "top25_year": std["top25_year"]}}


@router.get("/settings")
def get_settings():
    return config.load()


@router.post("/settings")
def update_settings(body: SettingsIn):
    """보낸 항목만 바뀐다."""
    changes = body.model_dump(exclude_none=True)
    for key, value in changes.items():
        if not config.is_allowed(value, config.CHOICES[key]):
            raise HTTPException(400, f"{key}는 {', '.join(map(str, config.CHOICES[key]))} 중 하나예요")
    return config.save(changes)
