#!/usr/bin/env bash
# 내 PC의 취약 앱 프로젝트(git 저장소)를 실험 VM에 배포한다. 커밋된 내용만 올라가고, REVISION 파일에 커밋을 남긴다.
#   bash lab/deploy.sh <프로젝트 폴더> <사용자@VM> [ssh 옵션…]      예: bash lab/deploy.sh ~/shop jubin@192.168.152.128 -i ~/.ssh/wescope_lab
set -euo pipefail
[[ $# -ge 2 ]] || { sed -n '3p' "$0" >&2; exit 1; }
project=$1 host=$2
shift 2
commit=$(git -C "$project" rev-parse HEAD)
git -C "$project" archive HEAD | ssh "$@" "$host" "set -e; cd /srv/wescope-lab/app; find . -mindepth 1 -delete; tar -xm; echo $commit > REVISION"
echo "배포했어요: ${commit:0:7} (앱은 몇 초 안에 새 코드로 다시 뜬다)"
