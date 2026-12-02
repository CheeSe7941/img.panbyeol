"""ClamAV(clamd) 연동 [1-6-1, 1-6-3, 2-4, 2-5].

clamd의 INSTREAM 프로토콜을 소켓으로 직접 사용한다. 엔진 오류는 안전 판정으로 대체하지 않는다.
이 엔진은 설치된 시그니처가 알고 있는 위협만 검사한다. 미지의 악성코드까지 탐지한다고 표시하지 않는다.
"""
import socket
import struct
import time
from datetime import datetime, timezone

import config

ENGINE = "clamav"
_CHUNK = 64 * 1024


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _target() -> str:
    return config.CLAMAV_SOCKET or f"{config.CLAMAV_HOST}:{config.CLAMAV_PORT}"


def _connect(timeout: float):
    """CLAMAV_SOCKET이 설정되어 있으면 유닉스 소켓, 아니면 TCP로 clamd에 연결한다."""
    if config.CLAMAV_SOCKET and hasattr(socket, "AF_UNIX"):
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        try:
            sock.connect(config.CLAMAV_SOCKET)
        except OSError:
            sock.close()
            raise
        return sock
    return socket.create_connection((config.CLAMAV_HOST, config.CLAMAV_PORT), timeout=timeout)


def _command(command: bytes, payload: bytes = None, timeout: float = 10.0) -> str:
    with _connect(timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall(command)
        if payload is not None:
            for i in range(0, len(payload), _CHUNK):
                chunk = payload[i:i + _CHUNK]
                sock.sendall(struct.pack("!I", len(chunk)) + chunk)
            sock.sendall(struct.pack("!I", 0))
        buf = b""
        while not buf.endswith(b"\x00"):
            part = sock.recv(4096)
            if not part:
                break
            buf += part
    return buf.rstrip(b"\x00").decode("utf-8", "replace").strip()


_version_cache = {}


def engine_version():
    """엔진 버전. clamd가 VERSION 명령을 막아 둔 경우(최신 기본값) 로컬 clamd 실행 파일에서 읽는다."""
    try:
        answer = _command(b"zVERSION\x00", timeout=5.0)
        if answer and "UNAVAILABLE" not in answer.upper():
            return answer
    except OSError:
        raise
    if "local" not in _version_cache:
        import shutil
        import subprocess
        _version_cache["local"] = None
        binary = shutil.which("clamd") or shutil.which("clamdscan")
        if binary:
            try:
                out = subprocess.run([binary, "--version"], capture_output=True, timeout=5).stdout
                _version_cache["local"] = out.decode("utf-8", "replace").strip() or None
            except (OSError, subprocess.SubprocessError):
                pass
    return _version_cache["local"]


def ping() -> dict:
    """엔진 상태 확인(화면 표시용)."""
    if not config.ENABLE_CLAMAV:
        return {"ok": False, "detail": "ENABLE_CLAMAV=False"}
    try:
        answer = _command(b"zPING\x00", timeout=2.0)
        return {"ok": answer == "PONG", "detail": engine_version() if answer == "PONG" else answer}
    except OSError as exc:
        return {"ok": False, "detail": f"clamd({_target()}) 연결 실패: {type(exc).__name__}"}


def parse_response(response: str):
    """clamd 응답을 (status, detection_name, detail)로 해석한다."""
    body = response.split(":", 1)[1].strip() if ":" in response else response
    if body == "OK":
        return "CLEAN", None, None
    if body.endswith("FOUND"):
        return "DETECTED", body[: -len("FOUND")].strip(), None
    return "ERROR", None, body[:200] or "빈 응답"


def scan_bytes(data: bytes) -> dict:
    result = {"engine": ENGINE, "engine_version": None, "status": "DISABLED", "detection_name": None,
              "confirmed": False, "rule_classification": None, "matches": [],
              "elapsed_ms": 0, "scanned_at": _now(), "detail": None}
    if not config.ENABLE_CLAMAV:
        result["detail"] = "ENABLE_CLAMAV=False. 검사를 완료한 것으로 간주하지 않는다."
        return result
    start = time.monotonic()
    try:
        result["engine_version"] = engine_version()
        status, name, detail = parse_response(
            _command(b"zINSTREAM\x00", data, timeout=float(config.SCAN_TIMEOUT_SECONDS)))
        result.update(status=status, detection_name=name, detail=detail)
        if status == "DETECTED":
            result["confirmed"] = True
            result["rule_classification"] = "clamav_signature"
    except socket.timeout:
        result.update(status="TIMEOUT", detail="clamd 응답 시간 초과")
    except OSError as exc:
        result.update(status="UNAVAILABLE",
                      detail=f"clamd({_target()}) 연결 실패: {type(exc).__name__}")
    result["elapsed_ms"] = int((time.monotonic() - start) * 1000)
    return result


scan_bytes.engine_name = ENGINE
