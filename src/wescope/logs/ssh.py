"""PC의 OpenSSH `ssh`로 서버 로그를 읽는다 (ARCHITECTURE §4-2, PRD 안전 원칙).

- 개인키 내용·암호는 읽지도 저장하지도 않는다: `-i <경로>`만 넘기거나 ssh-agent를 쓴다.
- 처음 보는 호스트 키는 믿지 않는다 (StrictHostKeyChecking=yes). 사용자가 터미널에서 한 번 접속해 둔 서버만.
- 암호를 묻지 않는다 (BatchMode=yes). 서버에 쓰지 않는다.
- 원격 명령은 아래 고정 목록만 만든다: stat · tail|head · zcat|tail|head · git rev-parse · head -n 1 · printenv SSH_CLIENT.
  경로는 한 번 더 검사하고 shlex.quote로 감싼다. 숫자는 int로만.
"""
import os
import re
import shlex
import shutil
import subprocess
import sys

from wescope.logs.source import FileStat, SourceError

SERVER_PATH = re.compile(r"/[A-Za-z0-9._/-]*")          # 원격 명령에 들어간다: 공백·따옴표·$·; 같은 글자 없이
HOST = re.compile(r"[A-Za-z0-9][A-Za-z0-9.:-]*")        # '-'로 시작하면 ssh 옵션이 된다
USER = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]*")
COMMIT = re.compile(r"[0-9a-f]{7,64}")
_DENIED = ("Permission denied", "허가 거부")


class FolderDenied(SourceError):
    """접속은 됐지만 로그 폴더를 볼 권한이 없음 ([연결 확인]이 접속 실패와 나눠 보인다)."""


def find_ssh() -> str | None:
    """Windows는 시스템 OpenSSH(ssh-agent 서비스와 맞물림)를 먼저, 없으면 PATH의 ssh."""
    if sys.platform == "win32":
        system = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "OpenSSH", "ssh.exe")
        if os.path.isfile(system):
            return system
    return shutil.which("ssh")


def _path(path: str) -> str:
    if not SERVER_PATH.fullmatch(path) or "/../" in f"{path}/":
        raise SourceError(f"서버 경로 형식이 아니에요: {path}")
    return shlex.quote(path)


def explain(stderr: str, ssh: dict) -> str:
    """ssh 실패(종료 코드 255)의 stderr → 사용자가 할 일을 담은 한국어. 키 내용은 stderr에 나오지 않는다."""
    where = f"ssh -p {ssh['port']} {ssh['user']}@{ssh['host']}"
    if "REMOTE HOST IDENTIFICATION HAS CHANGED" in stderr:
        return (f"서버의 호스트 키가 known_hosts에 저장된 것과 달라요. 서버를 다시 설치한 게 아니라면 중간에서 가로채는 공격일 수 "
                f"있어요. 확인한 뒤 터미널에서 known_hosts를 고치세요 ({where})")
    if "Host key verification failed" in stderr or "No ED25519 host key is known" in stderr \
            or re.search(r"No \S+ host key is known", stderr):
        return f"이 서버의 호스트 키가 known_hosts에 없어요. 터미널에서 `{where}`로 한 번 접속해 지문을 확인하고 저장하세요"
    if "Bad owner or permissions" in stderr or "UNPROTECTED PRIVATE KEY FILE" in stderr or "bad permissions" in stderr:
        return "SSH 설정 파일이나 개인키 파일의 권한이 너무 열려 있어서 ssh가 거부했어요. 본인만 읽을 수 있게 권한을 줄이세요"
    if "Permission denied" in stderr:
        return (f"서버가 로그인을 거부했어요 (사용자 {ssh['user']}). 이 PC의 공개키가 서버의 authorized_keys에 있는지, "
                "키 경로가 맞는지 확인하세요. 암호 로그인은 쓰지 않아요")
    if "Could not resolve hostname" in stderr:
        return f"서버 주소를 찾지 못했어요: {ssh['host']}"
    if "Connection refused" in stderr:
        return f"서버의 {ssh['port']}번 포트가 SSH 연결을 받지 않아요 (sshd가 꺼져 있거나 방화벽)"
    if "timed out" in stderr:
        return f"서버에 연결하지 못했어요 (시간 초과): {ssh['host']}:{ssh['port']}"
    if "Identity file" in stderr and "not accessible" in stderr:
        return "개인키 파일을 찾지 못했어요. 사이트 설정의 키 경로를 확인하세요"
    last = stderr.strip().splitlines()[-1][:200] if stderr.strip() else "알 수 없는 오류"
    return f"SSH로 접속하지 못했어요: {last}"


class SSHSource:
    def __init__(self, ssh: dict, *, run=subprocess.run, binary: str | None = None, timeout: float = 60):
        if not HOST.fullmatch(ssh["host"]) or not USER.fullmatch(ssh["user"]):
            raise SourceError("SSH 호스트·사용자 형식이 아니에요")
        self.ssh, self._run, self.timeout = ssh, run, timeout
        self.binary = binary or find_ssh()

    def argv(self, command: str) -> list[str]:
        if not self.binary:
            raise SourceError("이 PC에 ssh 프로그램이 없어요. Windows 설정 > 선택적 기능에서 'OpenSSH 클라이언트'를 설치하세요")
        key = self.ssh.get("key_path")
        return [self.binary, "-T", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", "-o", "UpdateHostKeys=no",
                "-o", "ConnectTimeout=10", "-o", "ServerAliveInterval=15", "-p", str(int(self.ssh["port"])),
                *(["-i", key, "-o", "IdentitiesOnly=yes"] if key else []),
                "--", f"{self.ssh['user']}@{self.ssh['host']}", command]

    def _exec(self, command: str) -> subprocess.CompletedProcess:
        try:
            done = self._run(self.argv(command), capture_output=True, stdin=subprocess.DEVNULL, timeout=self.timeout)
        except subprocess.TimeoutExpired:
            raise SourceError(f"서버 응답이 {int(self.timeout)}초 안에 오지 않았어요") from None
        except OSError as error:
            raise SourceError(f"ssh를 실행하지 못했어요: {error}") from None
        if done.returncode == 255:
            raise SourceError(explain(done.stderr.decode("utf-8", "replace"), self.ssh))
        return done

    def stat(self, paths: list[str]) -> dict[str, FileStat]:
        """없는 파일은 결과에서 빠진다. 디렉터리를 볼 권한이 없으면 오류."""
        done = self._exec("stat -L -c '%i %s %n' -- " + " ".join(_path(p) for p in paths))
        found = {}
        for line in done.stdout.decode("utf-8", "replace").splitlines():
            inode, size, name = (line.split(" ", 2) + ["", ""])[:3]
            if name in paths and inode.isdigit() and size.isdigit():
                found[name] = FileStat(int(inode), int(size))
        err = done.stderr.decode("utf-8", "replace")
        if any(d in err for d in _DENIED):
            raise FolderDenied("로그 폴더를 볼 권한이 없어요. 서버에서 이 사용자를 adm 그룹에 넣으세요 (sudo usermod -aG adm 사용자)")
        return found

    def read(self, path: str, offset: int, limit: int) -> bytes:
        start, size = int(offset) + 1, int(limit)
        if path.endswith(".gz"):
            command = f"zcat -- {_path(path)} | tail -c +{start} | head -c {size}"
        else:
            command = f"tail -c +{start} -- {_path(path)} | head -c {size}"
        done = self._exec(command)
        err = done.stderr.decode("utf-8", "replace")
        if not done.stdout and any(d in err for d in _DENIED):
            raise SourceError(f"{path}를 읽을 권한이 없어요. 서버에서 이 사용자를 adm 그룹에 넣으세요 (sudo usermod -aG adm 사용자)")
        if not done.stdout and ("cannot open" in err or "No such file" in err):
            raise SourceError(f"{path}를 열지 못했어요")
        return done.stdout

    def client_ip(self) -> str | None:
        """서버가 보는 이 PC의 IP. We-Scope 자신의 로그인·사이트 점검을 공격으로 알리지 않는 데 쓴다."""
        done = self._exec("printenv SSH_CLIENT")
        return (done.stdout.decode("utf-8", "replace").split() or [None])[0]

    def deploy_commit(self, deploy: dict) -> str | None:
        """배포된 커밋 (모르면 None). git 폴더의 소유자가 다르면 git이 거부한다 (safe.directory)."""
        if deploy["source"] == "git":
            done = self._exec(f"git -C {_path(deploy['path'])} rev-parse HEAD")
        else:
            done = self._exec(f"head -n 1 -- {_path(deploy['path'])}")
        value = done.stdout.decode("utf-8", "replace").strip().lower()
        return value if COMMIT.fullmatch(value) else None

    def check(self, paths: list[str], deploy: dict | None) -> list[dict]:
        """[연결 확인]: 접속 → 로그 파일마다 있는지·읽히는지 → 배포 커밋. 항목마다 {target, ok, message}."""
        results = [{"target": "접속", "ok": True, "message": f"{self.ssh['user']}@{self.ssh['host']}에 접속했어요"}]
        try:
            stats = self.stat(paths)
        except FolderDenied as error:     # 접속 실패(그 밖의 SourceError)는 부르는 쪽이 '접속' 항목 실패로 보인다
            return results + [{"target": "로그 폴더", "ok": False, "message": str(error)}]
        for path in paths:
            if path not in stats:
                results.append({"target": path, "ok": False, "message": "파일이 없어요. 경로를 확인하세요"})
                continue
            try:
                self.read(path, max(0, stats[path].size - 1), 1)
                results.append({"target": path, "ok": True, "message": f"읽을 수 있어요 ({stats[path].size:,}바이트)"})
            except SourceError as error:
                results.append({"target": path, "ok": False, "message": str(error)})
        if deploy:
            commit = self.deploy_commit(deploy)
            results.append({"target": "배포 커밋", "ok": bool(commit),
                            "message": f"커밋 {commit[:12]}" if commit else
                            "배포 커밋을 읽지 못했어요 (git 폴더 소유자가 다르면 safe.directory 설정이 필요해요)"})
        return results
