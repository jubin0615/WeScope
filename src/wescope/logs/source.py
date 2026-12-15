"""로그 파일을 읽는 곳. pull은 이 인터페이스만 쓴다: 서버(SSHSource)든 이 PC(LocalSource, 테스트·같은 PC용)든 같다.

경로는 Site 등록 때 검증된 서버 절대 경로(`/[A-Za-z0-9._/-]*`)다. 교체된 파일은 `<경로>.1`(이름 바꾸기·copytruncate)과
`<경로>.1.gz`(바로 압축)만 본다. shortcut: 꺼져 있는 동안 두 번 넘게 교체되면 그 사이 줄은 놓친다 (개수는 기록).
"""
import gzip
import os
from dataclasses import dataclass


class SourceError(Exception):
    """로그를 읽지 못함. 메시지는 사용자에게 그대로 보이는 한국어 (원인과 할 일)."""


@dataclass(frozen=True)
class FileStat:
    inode: int
    size: int                 # .gz면 압축된 크기 (읽을 때는 푼 내용 기준 offset)


def rotated_names(path: str) -> list[str]:
    return [f"{path}.1", f"{path}.1.gz"]


class LocalSource:
    """이 PC의 파일을 서버 로그처럼 읽는다. 경로 앞에 root를 붙인다 (테스트가 임시 폴더를 서버처럼 쓴다)."""

    def __init__(self, root: str = ""):
        self.root = root

    def _real(self, path: str) -> str:
        return os.path.join(self.root, path.lstrip("/")) if self.root else path

    def stat(self, paths: list[str]) -> dict[str, FileStat]:
        found = {}
        for path in paths:
            try:
                st = os.stat(self._real(path))
            except FileNotFoundError:
                continue
            except PermissionError:
                raise SourceError(f"{path}를 읽을 권한이 없어요") from None
            found[path] = FileStat(st.st_ino, st.st_size)
        return found

    def read(self, path: str, offset: int, limit: int) -> bytes:
        try:
            if path.endswith(".gz"):
                with gzip.open(self._real(path), "rb") as f:
                    f.seek(offset)
                    return f.read(limit)
            with open(self._real(path), "rb") as f:
                f.seek(offset)
                return f.read(limit)
        except OSError as error:
            raise SourceError(f"{path}를 읽지 못했어요: {error.strerror or error}") from None

    def client_ip(self) -> str | None:
        return None           # 접속하지 않으므로 서버 로그에 남는 내 IP가 없다

    def deploy_commit(self, deploy: dict) -> str | None:
        if deploy["source"] == "file":
            try:
                with open(self._real(deploy["path"]), encoding="utf-8") as f:
                    return f.readline().strip()
            except OSError:
                return None
        return None           # git은 SSHSource에서만 (테스트는 file로)
