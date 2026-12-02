"""테스트 공통 도구. 임시 저장 폴더와 임시 DB를 쓰고, 검사 엔진은 가짜(정상 응답) 엔진으로 대체한다."""
import io
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import config  # noqa: E402


def clean_engine(name):
    def engine(data):
        return {"engine": name, "engine_version": "test", "status": "CLEAN", "detection_name": None,
                "confirmed": False, "rule_classification": None, "matches": [], "elapsed_ms": 0,
                "scanned_at": "2026-01-01T00:00:00+00:00", "detail": None}
    engine.engine_name = name
    return engine


def detecting_engine(name, detection="Test.Signature"):
    def engine(data):
        return {**clean_engine(name)(data), "status": "DETECTED", "detection_name": detection,
                "confirmed": True, "rule_classification": "clamav_signature"}
    engine.engine_name = name
    return engine


def failing_engine(name, status="UNAVAILABLE"):
    def engine(data):
        return {**clean_engine(name)(data), "status": status, "detail": "테스트용 실패"}
    engine.engine_name = name
    return engine


@pytest.fixture
def engines():
    return [clean_engine("clamav"), clean_engine("yara")]


@pytest.fixture(autouse=True)
def isolated_storage(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "UPLOAD_DIR", str(tmp_path / "uploads"))
    monkeypatch.setattr(config, "QUARANTINE_DIR", str(tmp_path / "quarantine"))
    monkeypatch.setattr(config, "REPORT_DIR", str(tmp_path / "reports"))
    return tmp_path


@pytest.fixture
def session(tmp_path):
    from database import db_manager
    db_manager.configure(f"sqlite:///{tmp_path / 'test.db'}")
    s = db_manager.new_session()
    yield s
    s.close()


def _gradient(width=64, height=64):
    from PIL import Image
    im = Image.new("RGB", (width, height))
    im.putdata([((x * 4) % 256, (y * 4) % 256, ((x // 8 + y // 8) * 16) % 256)
                for y in range(height) for x in range(width)])
    return im


def make_png(width=64, height=64, **save_kwargs) -> bytes:
    buf = io.BytesIO()
    _gradient(width, height).save(buf, "PNG", **save_kwargs)
    return buf.getvalue()


def make_jpeg(width=64, height=64, quality=90) -> bytes:
    buf = io.BytesIO()
    _gradient(width, height).save(buf, "JPEG", quality=quality)
    return buf.getvalue()


def make_gif(frames=4, width=32, height=32, duration=80) -> bytes:
    from PIL import Image
    images = []
    for i in range(frames):
        im = Image.new("RGB", (width, height), (i * 40 % 256, 30, 200 - i * 30 % 200))
        for k in range(8):
            im.putpixel(((i * 5 + k) % width, (i * 3) % height), (255, 255, 0))
        images.append(im)
    buf = io.BytesIO()
    images[0].save(buf, "GIF", save_all=True, append_images=images[1:], duration=duration, loop=0)
    return buf.getvalue()
