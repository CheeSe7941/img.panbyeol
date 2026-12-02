"""함정 테스트 4, 5, 10, 15, 16: 형식 위장, 손상 파일, 종료부 추가 데이터, 엔진 실패, EICAR."""
import config
from scanner import binary_checker, pipeline, verdict
from tests.conftest import clean_engine, failing_engine, make_gif, make_jpeg, make_png
from upload import file_validator


def test_signature_sniffing():
    assert file_validator.sniff_signature(make_png()) == "PNG"
    assert file_validator.sniff_signature(make_jpeg()) == "JPEG"
    assert file_validator.sniff_signature(make_gif()) == "GIF"
    assert file_validator.sniff_signature(b"MZ\x90\x00") == "PE"
    assert file_validator.sniff_signature(b"hello") is None


def test_jpeg_with_png_extension_is_abnormal(engines):
    result = pipeline.analyze_bytes(make_jpeg(), "photo.png", "image/png", None, engines)
    assert result["final_verdict"] == verdict.ABNORMAL
    assert result["risk_severity"] != "Critical"
    mismatch = [f for f in result["raw_findings"] if f["finding_type"] == "format_mismatch"][0]
    assert mismatch["evidence"]["signature"] == "JPEG" and "확장자" in mismatch["evidence"]["mismatched"]


def test_mime_and_filename_alone_do_not_make_a_file_valid(engines):
    result = pipeline.analyze_bytes(b"not an image at all", "ok.png", "image/png", None, engines)
    assert result["final_verdict"] == verdict.ABNORMAL


def test_unsupported_formats_are_abnormal(engines):
    for data, name in ((b"RIFF\x00\x00\x00\x00WEBPVP8 ", "a.webp"), (b"<svg xmlns='x'></svg>", "a.svg"),
                       (b"MZ" + b"\x00" * 64, "a.exe")):
        result = pipeline.analyze_bytes(data, name, None, None, engines)
        assert result["final_verdict"] == verdict.ABNORMAL


def test_corrupted_image_is_never_safe(engines):
    data = make_png(64, 64)
    broken = data[: len(data) // 2]
    result = pipeline.analyze_bytes(broken, "broken.png", "image/png", None, engines)
    assert result["final_verdict"] == verdict.ABNORMAL
    assert any(f["finding_type"] == "decode_error" for f in result["raw_findings"])


def test_trailing_data_reports_offset_and_length_but_not_malware(engines):
    for data, name in ((make_png(), "a.png"), (make_jpeg(), "a.jpg"), (make_gif(), "a.gif")):
        tail = (config.TRAILING_TEST_MARKER + "hello").encode()
        result = pipeline.analyze_bytes(data + tail, name, None, None, engines)
        finding = [f for f in result["raw_findings"] if f["finding_type"] == "trailing_data"][0]
        assert finding["evidence"]["offset"] == len(data)
        assert finding["evidence"]["length"] == len(tail)
        assert result["final_verdict"] == verdict.SUSPICIOUS
        assert result["risk_severity"] == "Medium"


def test_clean_files_have_no_trailing_data():
    for data, fmt in ((make_png(), "PNG"), (make_jpeg(), "JPEG"), (make_gif(), "GIF")):
        info, findings = binary_checker.inspect(data, fmt)
        assert info.end_offset == len(data) and not findings


def test_engine_failure_is_hold_not_safe():
    for bad in ([failing_engine("clamav"), clean_engine("yara")],
                [clean_engine("clamav"), failing_engine("yara", "NO_RULES")],
                [clean_engine("clamav")]):
        result = pipeline.analyze_bytes(make_png(), "a.png", "image/png", None, bad)
        assert result["final_verdict"] == verdict.HOLD
        assert result["risk_severity"] == "Unknown"


def test_real_engines_unavailable_means_hold(monkeypatch, tmp_path):
    monkeypatch.setattr(config, "CLAMAV_PORT", 1)           # 닫힌 포트
    monkeypatch.setattr(config, "CLAMAV_SOCKET", "")
    monkeypatch.setattr(config, "YARA_RULES_PATH", str(tmp_path / "no_rules"))
    result = pipeline.analyze_bytes(make_png(), "a.png", "image/png")
    assert result["final_verdict"] == verdict.HOLD
    assert {r["engine"] for r in result["engine_results"]} == {"clamav", "yara"}


def test_eicar_is_checked_as_a_separate_file_only():
    """EICAR 문자열은 별도 테스트 파일로만 쓰고 이미지 안에 넣지 않는다. clamd가 없으면 연동 확인을 건너뛴다."""
    import pytest
    from evaluation import evaluation_runner
    from scanner import clamav_scanner
    eicar = ("X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*").encode("ascii")
    if clamav_scanner.scan_bytes(b"ping")["status"] != "CLEAN":
        pytest.skip("clamd가 실행 중이 아님")
    outcome = evaluation_runner.run_engine_integration_check(eicar, [clamav_scanner.scan_bytes])
    assert outcome["detected"] is True
