"""함정 테스트 21, 22: 안전 재생성은 원본을 보존하고 새 파일을 다시 검사한다."""
from database.models import Sanitization, Scan
from mutation_lab import metadata_mutation, trailing_data_test
from sanitization import rescan_manager
from scanner import verdict
from tests.conftest import failing_engine, clean_engine, make_gif, make_jpeg, make_png
from upload import upload_manager


def _upload(session, engines, data, name):
    return upload_manager.process_batch(session, [(name, None, data)], None, engines)[0]["upload"]


def test_original_is_preserved_and_new_file_is_rescanned(session, engines):
    dirty, _ = metadata_mutation.mutate(make_png(), "PNG", "add", "secret-note")
    dirty, _ = trailing_data_test.append(dirty, "tail")
    original = _upload(session, engines, dirty, "dirty.png")
    before = upload_manager.read_bytes(original)
    done = rescan_manager.sanitize(session, original, "strip_all", None, engines)

    assert upload_manager.read_bytes(original) == before == dirty           # 원본 그대로
    assert done["output"].id != original.id and done["output"].sha256 != original.sha256
    assert session.query(Scan).filter(Scan.upload_id == done["output"].id).count() == 1   # 새 파일 재검사
    assert done["result"]["final_verdict"] == verdict.SAFE
    comparison = done["comparison"]
    assert comparison["pixels"]["comparable"] and comparison["pixels"]["changed_pixels"] == 0
    assert comparison["binary"]["trailing_bytes_not_copied"] == len(dirty) - dirty.rindex(b"IMGPANBYEOL")
    assert "Comment" in comparison["metadata_removed"]["removed_keys"]
    record = session.query(Sanitization).one()
    assert record.original_id == original.id and record.rescan_status == "안전/Info"


def test_rebuild_success_alone_is_not_safe(session, engines):
    original = _upload(session, engines, make_png(), "a.png")
    broken = [failing_engine("clamav"), clean_engine("yara")]
    done = rescan_manager.sanitize(session, original, None, None, broken)
    assert done["result"]["final_verdict"] == verdict.HOLD                  # 재생성은 됐지만 검사 미완료
    assert any("안전을 보장하지 않는다" in e for e in done["comparison"]["explanations"])


def test_sha_change_is_not_the_success_criterion_for_jpeg_and_gif(session, engines):
    jpeg = _upload(session, engines, make_jpeg(), "p.jpg")
    done = rescan_manager.sanitize(session, jpeg, None, None, engines)
    assert done["comparison"]["binary_identical"] is False
    assert done["comparison"]["pixels"]["comparable"] is True               # 픽셀·메타데이터를 함께 비교
    assert "metadata_removed" in done["comparison"]

    gif = _upload(session, engines, make_gif(frames=5), "g.gif")
    done = rescan_manager.sanitize(session, gif, None, None, engines)
    frames = done["comparison"]["frames"]
    assert frames["count_a"] == 5 and frames["count_b"] == 5 and frames["durations_equal"]
    assert done["result"]["format"] == "GIF"
