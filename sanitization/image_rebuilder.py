"""안전 재생성: 격리된 별도 프로세스에서 디코딩하고 새 파일로 다시 인코딩한다 [1-10].

격리 수준(구현 범위를 넘는 주장을 하지 않는다):
- 별도 프로세스 + 실행 시간 제한(SCAN_TIMEOUT_SECONDS)
- POSIX: CPU 시간·메모리(RLIMIT) 제한, 최소 환경변수, 임시 작업 폴더
- 네트워크 차단은 운영체제 기능(컨테이너, 방화벽, 별도 계정)이 필요하다. 이 코드는 작업자가
  네트워크 코드를 전혀 쓰지 않도록 할 뿐이며, OS 수준 차단은 배포 환경에서 설정해야 한다.
"""
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

import config

_WORKER = Path(__file__).with_name("rebuild_worker.py")
_MEMORY_LIMIT_BYTES = 2 * 1024 ** 3


class RebuildError(RuntimeError):
    pass


def _limits():
    try:
        import resource
    except ImportError:      # Windows: RLIMIT 없음. 시간 제한만 적용된다.
        return None

    def apply():
        cpu = config.SCAN_TIMEOUT_SECONDS
        resource.setrlimit(resource.RLIMIT_CPU, (cpu, cpu))
        resource.setrlimit(resource.RLIMIT_AS, (_MEMORY_LIMIT_BYTES, _MEMORY_LIMIT_BYTES))
    return apply


def rebuild(data: bytes, fmt: str, policy: str = "strip_all"):
    """(새 파일 바이트, 작업 요약)을 돌려준다. 원본 바이트는 임시 사본으로만 전달한다."""
    if fmt not in config.ALLOWED_FORMATS:
        raise RebuildError("허용 형식만 재생성할 수 있습니다.")
    with tempfile.TemporaryDirectory(prefix="imgpanbyeol_") as tmp:
        src, dst = Path(tmp) / "input.bin", Path(tmp) / "output.bin"
        src.write_bytes(data)
        os.chmod(src, 0o400)
        env = {"PATH": os.environ.get("PATH", ""), "PYTHONIOENCODING": "utf-8"}
        if os.environ.get("SYSTEMROOT"):
            env["SYSTEMROOT"] = os.environ["SYSTEMROOT"]
        try:
            proc = subprocess.run(
                [sys.executable, str(_WORKER), str(src), str(dst), fmt, policy,
                 str(config.MAX_IMAGE_PIXELS), str(config.MAX_GIF_FRAMES), str(config.MAX_GIF_TOTAL_PIXELS)],
                cwd=tmp, env=env, capture_output=True, timeout=config.SCAN_TIMEOUT_SECONDS,
                preexec_fn=_limits() if os.name == "posix" else None)
        except subprocess.TimeoutExpired:
            raise RebuildError("재생성 시간 초과")
        try:
            summary = json.loads(proc.stdout.decode("utf-8", "replace").strip().splitlines()[-1])
        except (ValueError, IndexError):
            summary = {"error": "NoOutput"}
        if proc.returncode != 0 or "error" in summary or not dst.is_file():
            raise RebuildError(f"재생성 실패: {summary.get('error', proc.returncode)}")
        return dst.read_bytes(), summary
