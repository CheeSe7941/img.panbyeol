"""함정 테스트 1, 3, 23, 25: 일괄 업로드 제한, 중복 식별, 경로 조작, 저장소 비밀 관리."""
from pathlib import Path

import pytest

import config
from scanner import verdict
from security import filename_validator, path_protection
from tests.conftest import make_png
from upload import batch_manager, upload_manager


def test_ten_files_allowed_eleven_rejected():
    assert batch_manager.validate_file_count(1) == 1
    assert batch_manager.validate_file_count(10) == 10
    with pytest.raises(batch_manager.BatchLimitError):
        batch_manager.validate_file_count(11)
    with pytest.raises(batch_manager.BatchLimitError):
        batch_manager.validate_file_count(0)


def test_batch_of_eleven_is_rejected_before_storing(session, engines):
    files = [(f"a{i}.png", "image/png", make_png(16 + i, 16)) for i in range(11)]
    with pytest.raises(batch_manager.BatchLimitError):
        upload_manager.process_batch(session, files, "MEDIUM", engines)
    assert not list(config.resolve_path(config.UPLOAD_DIR).glob("*"))


def test_cumulative_uploads_across_requests(session, engines):
    first = [(f"a{i}.png", "image/png", make_png(16 + i, 16)) for i in range(10)]
    second = [(f"b{i}.png", "image/png", make_png(16, 40 + i)) for i in range(3)]
    upload_manager.process_batch(session, first, None, engines)
    upload_manager.process_batch(session, second, None, engines)
    from database import repository
    assert len(repository.list_uploads(session)) == 13


def test_duplicate_identified_by_sha256_without_changing_verdict(session, engines):
    data = make_png()
    first = upload_manager.process_batch(session, [("a.png", "image/png", data)], None, engines)[0]
    again = upload_manager.process_batch(session, [("a.png", "image/png", data)], None, engines)[0]
    assert again["duplicate"] is True and again["upload"].id == first["upload"].id
    assert again["result"]["final_verdict"] == first["result"]["final_verdict"] == verdict.SAFE
    assert any(f["finding_type"] == "duplicate_file" for f in again["result"]["raw_findings"])


def test_path_traversal_filename_does_not_change_storage_path(session, engines):
    out = upload_manager.process_batch(
        session, [("../../etc/passwd.png", "image/png", make_png())], None, engines)[0]
    path = upload_manager.stored_path(out["upload"])
    assert path.parent == config.resolve_path(config.UPLOAD_DIR).resolve()
    assert ".." not in out["upload"].original_name and "/" not in out["upload"].original_name
    assert filename_validator.has_path_tricks("../../etc/passwd.png")
    with pytest.raises(path_protection.PathViolation):
        path_protection.safe_join(config.resolve_path(config.UPLOAD_DIR), "../evil.png")


def test_original_is_stored_read_only_with_server_generated_name(session, engines):
    out = upload_manager.process_batch(session, [("my cat.png", "image/png", make_png())], None, engines)[0]
    path = upload_manager.stored_path(out["upload"])
    assert path.name != "my cat.png" and len(path.stem) == 32
    assert path.stat().st_mode & 0o222 == 0


def test_oversized_file_is_held_and_not_stored(session, engines, monkeypatch):
    monkeypatch.setattr(config, "MAX_FILE_SIZE_MB", 0.0001)
    out = upload_manager.process_batch(session, [("big.png", "image/png", make_png(128, 128))], None, engines)[0]
    assert out["upload"] is None
    assert out["result"]["final_verdict"] == verdict.HOLD and out["result"]["risk_severity"] == "Unknown"


def test_gitignore_and_env_example_keep_secrets_out():
    root = Path(config.BASE_DIR)
    ignore = (root / ".gitignore").read_text(encoding="utf-8").splitlines()
    for entry in (".env", ".env.*", "!.env.example", "*.db", "storage/uploads/", "storage/quarantine/",
                  "*.pem", "*.key"):
        assert entry in ignore
    for line in (root / ".env.example").read_text(encoding="utf-8").splitlines():
        if "=" in line and not line.startswith("#"):
            key, value = line.split("=", 1)
            if any(word in key for word in ("PASSWORD", "SECRET", "TOKEN", "KEY")):
                assert value == ""
