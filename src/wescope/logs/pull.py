"""커서 기준으로 새로 쌓인 줄만 읽는다 (ARCHITECTURE §4-2 LogCursor, §8 로그 교체).

커서 = (inode, offset). 지금 파일과 비교해서:
- 같은 inode, 크기 ≥ offset → 이어 읽기
- 같은 inode, 크기 < offset → copytruncate: 남은 부분은 `.1`(없으면 `.1.gz`)에 복사됐다 → 거기서 offset부터, 그다음 지금 파일 처음부터
- inode가 바뀜 → 이름 바꾸기: inode가 같은 `.1`, 없으면 바로 압축된 `.1.gz`의 offset부터, 그다음 새 파일 처음부터
줄 단위로만 넘긴다: 끝의 덜 쓴 줄은 다음 회차에. 덩어리마다 save(이벤트, 커서)를 부르고, 저장소는 둘을 한 트랜잭션으로 쓴다
(중간에 끊겨도 중복·누락 없음). 한 회차에 파일당 최대 MAX_BYTES, 남은 것은 다음 회차.
"""
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from wescope.logs.parse import IGNORED, PARSERS
from wescope.logs.source import FileStat, SourceError, rotated_names

CHUNK = 1 << 20
MAX_BYTES = 8 << 20
FIRST_TAIL = 1 << 20          # 처음 가져올 때는 최근 1MB만 (몇 GB 쌓인 로그를 한 번에 받지 않게)
_TZ = re.compile(rb"\[[^\]]*? ([+-])(\d{2})(\d{2})\]")


@dataclass
class FileReport:
    path: str
    kind: str
    new: int = 0              # 저장한 이벤트
    broken: int = 0           # 형식이 맞지 않아 건너뛴 줄
    ignored: int = 0          # 읽었지만 관제에 쓰지 않는 줄 (sshd의 다른 메시지 등)
    notes: list[str] = field(default_factory=list)
    error: str | None = None


def _server_tz(data: bytes, tz):
    """접근 로그 마지막 줄의 시간대 (error.log에는 시간대가 없어 이것으로 읽는다)."""
    found = _TZ.findall(data[-4096:])
    if not found:
        return tz
    sign, hours, minutes = found[-1]
    delta = timedelta(hours=int(hours), minutes=int(minutes))
    return timezone(-delta if sign == b"-" else delta)


def _segments(path: str, cursor: dict | None, stats: dict[str, FileStat], report: FileReport):
    """[(읽을 파일, 시작 offset, 그 파일을 읽는 동안의 커서 inode, 끝까지 다 읽어야 하는 이전 파일인가)]"""
    now = stats[path]
    if cursor is None:
        start = max(0, now.size - FIRST_TAIL)
        if start:
            report.notes.append(f"처음 가져와서 최근 {FIRST_TAIL >> 20}MB만 읽었어요")
        return [(path, start, now.inode, False)], start > 0
    if cursor["inode"] == now.inode and now.size >= cursor["offset"]:
        return [(path, cursor["offset"], now.inode, False)], False
    plain, packed = rotated_names(path)
    copytruncate = cursor["inode"] == now.inode
    if not copytruncate and plain in stats and stats[plain].inode == cursor["inode"]:
        old = plain
    elif copytruncate and plain in stats:
        old = plain
    elif packed in stats:
        old = packed
    else:
        report.notes.append("로그가 교체된 뒤 이전 파일을 찾지 못해 그 사이 줄을 놓쳤을 수 있어요")
        return [(path, 0, now.inode, False)], False
    report.notes.append("로그 파일이 교체돼 이전 파일의 남은 부분부터 읽었어요")
    # 이전 파일을 읽는 동안의 커서는 그 파일의 inode: 도중에 멈춰도 다음 회차가 같은 파일을 다시 찾는다
    return [(old, cursor["offset"], stats[old].inode, True), (path, 0, now.inode, False)], False


def pull_file(source, site_id: str, log: dict, cursor: dict | None, stats: dict[str, FileStat], save, tz=timezone.utc):
    """한 로그 파일. save(events, cursor, report)는 저장소에 한 트랜잭션으로 쓴다. 돌려주는 값: (FileReport, 서버 시간대)."""
    path, kind = log["path"], log["kind"]
    report = FileReport(path, kind)
    if path not in stats:
        report.error = "파일이 없어요"
        return report, tz
    parse = PARSERS[kind]
    segments, skip_first = _segments(path, cursor, stats, report)
    budget = MAX_BYTES
    last_ts = cursor["last_ts"] if cursor else None
    for index, (name, offset, inode, finish) in enumerate(segments):
        # stat으로 본 크기까지만: SSH로 auth.log를 읽는 접속이 auth.log에 줄을 남겨서, 끝까지 읽으면 끝나지 않는다
        stop = None if name.endswith(".gz") else stats[name].size     # .gz는 stat 크기가 압축 크기라 빈 응답까지
        while budget > 0:
            size = min(CHUNK, budget, stop - offset if stop is not None else CHUNK)
            data = source.read(name, offset, size) if size > 0 else b""
            if not data:
                if index + 1 < len(segments):      # 이전 파일을 다 읽었으면 지금 파일 처음으로 커서를 옮긴다
                    save([], {"path": path, "kind": kind, "inode": segments[index + 1][2], "offset": 0,
                              "last_ts": last_ts}, report)
                break
            end = data.rfind(b"\n") + 1
            if skip_first:                         # 1MB 중간부터 읽었으면 첫 줄은 잘린 줄
                cut = data.find(b"\n") + 1
                data, offset, end, skip_first = data[cut:], offset + cut, end - cut, False
            if end <= 0:
                if len(data) >= CHUNK:             # 1MB가 넘는 한 줄: 버린다
                    end = len(data)
                    report.broken += 1
                elif finish:                       # 다 쓴 이전 파일의 마지막 줄
                    end = len(data)
                else:
                    break                          # 덜 쓴 줄: 다음 회차에
            events = []
            for raw in data[:end].splitlines():
                line = raw.decode("utf-8", "replace")
                if not line.strip():
                    continue
                event = parse(line, site_id, tz) if kind in ("error", "auth") else parse(line, site_id)
                if event is None:
                    report.broken += 1
                elif event is IGNORED:
                    report.ignored += 1
                else:
                    events.append(event)
                    last_ts = max(last_ts or event.ts, event.ts)
            if kind == "access":
                tz = _server_tz(data[:end], tz)
            offset += end
            budget -= end
            save(events, {"path": path, "kind": kind, "inode": inode, "offset": offset, "last_ts": last_ts}, report)
            report.new += len(events)
        if budget <= 0:
            report.notes.append("한 번에 읽는 양을 넘어 나머지는 다음에 가져와요")
            break
    return report, tz


def _initial_tz(source, logs: list[dict], stats: dict[str, FileStat]):
    """접근 로그 끝부분(막 교체돼 비었으면 .1)에서 서버 시간대. 커서와 따로 읽는다: 이번 회차에 새 접근 줄이 없어도
    error.log·auth.log를 지난 회차와 같은 시간대로 읽어야 해서."""
    if not any(log["kind"] != "access" for log in logs):
        return timezone.utc
    for log in logs:
        if log["kind"] != "access":
            continue
        for name in (log["path"], rotated_names(log["path"])[0]):
            if stats.get(name) and stats[name].size:
                try:
                    return _server_tz(source.read(name, max(0, stats[name].size - 4096), 4096), timezone.utc)
                except SourceError:
                    break
    return timezone.utc


def pull_site(source, site: dict, cursors: dict[str, dict], save) -> list[FileReport]:
    """사이트의 로그 전부. 접근 로그로 서버 시간대를 알아낸 뒤 error.log·auth.log(시간대 없는 형식)에 쓴다. 파일 하나가 실패해도 나머지는 읽는다."""
    logs = sorted(site["logs"], key=lambda log: log["kind"] != "access")
    names = [n for log in logs for n in [log["path"], *rotated_names(log["path"])]]
    stats = source.stat(names)       # 접속 실패는 여기서 SourceError → 부르는 쪽이 사이트 전체 실패로
    reports, tz = [], _initial_tz(source, logs, stats)
    for log in logs:
        try:
            report, tz = pull_file(source, site["id"], log, cursors.get(log["path"]), stats, save, tz)
        except SourceError as error:
            report = FileReport(log["path"], log["kind"], error=str(error))
        reports.append(report)
    return reports
