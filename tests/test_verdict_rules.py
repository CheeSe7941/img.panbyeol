"""함정 테스트 26~32: 판정 우선순위, 민감도, 위험도 등급."""
import pytest

import config
from scanner import pipeline, verdict
from scanner.findings import make_finding
from tests.conftest import clean_engine, detecting_engine, failing_engine, make_png

CLEAN = [clean_engine("clamav")(b""), clean_engine("yara")(b"")]
DETECTED = [detecting_engine("clamav")(b""), clean_engine("yara")(b"")]
FAILED = [failing_engine("clamav")(b""), clean_engine("yara")(b"")]

weak = lambda group="lsb": make_finding("lsb_statistical_anomaly", "pixels", cause_group=group)
medium = lambda: make_finding("trailing_data", "offset 10", {"offset": 10, "length": 5})
abnormal = lambda: make_finding("format_mismatch", "offset 0")


def test_priority_order_malware_abnormal_hold_suspicious_safe():
    hold = [{"code": "gif_frame_limit", "detail": "x"}]
    assert verdict.decide([abnormal(), medium()], DETECTED, None, hold)["final_verdict"] == verdict.MALWARE
    assert verdict.decide([abnormal(), medium()], FAILED, None, hold)["final_verdict"] == verdict.ABNORMAL
    assert verdict.decide([medium()], CLEAN, None, hold)["final_verdict"] == verdict.HOLD
    assert verdict.decide([medium()], CLEAN)["final_verdict"] == verdict.SUSPICIOUS
    assert verdict.decide([], CLEAN)["final_verdict"] == verdict.SAFE
    assert verdict.VERDICT_PRIORITY == ["악성코드 탐지", "비정상", "분석 보류", "취약 의심", "안전"]


def test_every_verdict_keeps_reasons_and_raw_findings():
    for findings, engines in (([abnormal()], CLEAN), ([medium()], CLEAN), ([], CLEAN), ([], FAILED),
                              ([weak()], DETECTED)):
        result = verdict.decide(findings, engines)
        assert result["reasons"], result
        assert len(result["raw_findings"]) == len(findings)
        assert result["display"] == f"{result['final_verdict']}/{result['risk_severity']}"


def test_default_sensitivity_is_medium_and_invalid_values_are_rejected():
    assert verdict.validate_sensitivity(None) == "MEDIUM"
    assert verdict.validate_sensitivity("") == "MEDIUM"
    for ok in ("LOW", "MEDIUM", "HIGH", "IMPOSSIBLE"):
        assert verdict.validate_sensitivity(ok) == ok
    for bad in ("low", "EXTREME", "0", 3, "HIGH; DROP TABLE"):
        with pytest.raises(verdict.InvalidSensitivity) as info:
            verdict.validate_sensitivity(bad)
        assert info.value.allowed == ["HIGH", "IMPOSSIBLE", "LOW", "MEDIUM"]


def test_low_sensitivity_still_reports_confirmed_malware_and_validation():
    assert verdict.decide([], DETECTED, "LOW")["final_verdict"] == verdict.MALWARE
    assert verdict.decide([abnormal()], CLEAN, "LOW")["final_verdict"] == verdict.ABNORMAL
    assert verdict.decide([], FAILED, "LOW")["final_verdict"] == verdict.HOLD
    result = pipeline.analyze_bytes(make_png(), "a.png", None, "LOW",
                                    [detecting_engine("clamav"), clean_engine("yara")])
    assert result["final_verdict"] == verdict.MALWARE and result["risk_severity"] == "Critical"


def test_sensitivity_selects_evidence_but_preserves_raw_signals():
    findings = [weak(), medium()]
    low = verdict.decide(findings, CLEAN, "LOW")
    mid = verdict.decide(findings, CLEAN, "MEDIUM")
    high = verdict.decide(findings, CLEAN, "HIGH")
    assert low["final_verdict"] == verdict.SAFE and low["risk_severity"] == "Info"
    assert mid["final_verdict"] == verdict.SUSPICIOUS and mid["risk_severity"] == "Medium"
    assert high["final_verdict"] == verdict.SUSPICIOUS
    for result in (low, mid, high):
        assert len(result["raw_findings"]) == 2
    assert {f["finding_type"] for f in low["reference_findings"]} == {"lsb_statistical_anomaly", "trailing_data"}


def test_weak_lsb_signal_at_high_is_suspicious_low_never_malware():
    result = verdict.decide([weak()], CLEAN, "HIGH")
    assert (result["final_verdict"], result["risk_severity"]) == (verdict.SUSPICIOUS, "Low")
    assert any("오탐" in note for note in result["notes"])
    assert verdict.decide([weak()], CLEAN, "MEDIUM")["final_verdict"] == verdict.SAFE


def test_risk_levels():
    risk = lambda fs, s="HIGH": verdict.decide(fs, CLEAN, s)["risk_severity"]
    assert risk([]) == "Info"
    assert risk([weak()]) == "Low"
    assert risk([weak("a"), weak("b")]) == "Medium"
    assert risk([weak("a"), weak("a")]) == "Low"                 # 같은 원인은 한 번만 센다
    assert risk([medium()]) == "Medium"
    assert risk([medium(), make_finding("lsb_test_marker", "pixel")]) == "High"
    assert risk([weak("a"), weak("b"), weak("c"), weak("d")]) == "Medium"   # 약한 근거만으로 High 금지
    assert risk([abnormal()]) == "High"


def test_critical_only_from_confirmed_engine_detection():
    many = [abnormal(), medium(), make_finding("lsb_test_marker", "p"), weak("a"), weak("b"),
            make_finding("yara_heuristic_match", "offset 1", cause_group="yara:x")]
    assert verdict.decide(many, CLEAN, "HIGH")["risk_severity"] != "Critical"
    heuristic = [clean_engine("clamav")(b""),
                 {**clean_engine("yara")(b""), "status": "HEURISTIC_MATCH", "confirmed": False}]
    result = verdict.decide([make_finding("yara_heuristic_match", "offset 1")], heuristic, "LOW")
    assert (result["final_verdict"], result["risk_severity"]) == (verdict.SUSPICIOUS, "Medium")
    assert verdict.decide([], DETECTED)["risk_severity"] == "Critical"


def test_failed_required_check_is_unknown_and_hold():
    for engines in (FAILED, [clean_engine("clamav")(b"")], [],
                    [{**clean_engine("clamav")(b""), "status": "DISABLED"}, clean_engine("yara")(b"")]):
        result = verdict.decide([], engines)
        assert (result["final_verdict"], result["risk_severity"]) == (verdict.HOLD, "Unknown")


def test_yara_confirmed_requires_classification_and_approval(tmp_path, monkeypatch):
    yara = pytest.importorskip("yara")
    import hashlib, json
    from scanner import yara_scanner
    rule = ('rule Demo { meta: classification = "malware_confirmed" version = "3" '
            'strings: $a = "PANBYEOL-DEMO-PATTERN" condition: $a }')
    (tmp_path / "demo.yar").write_text(rule)
    monkeypatch.setattr(config, "YARA_RULES_PATH", str(tmp_path))
    data = make_png() + b"PANBYEOL-DEMO-PATTERN"
    unapproved = yara_scanner.scan_bytes(data)
    assert unapproved["status"] == "HEURISTIC_MATCH" and unapproved["confirmed"] is False
    digest = hashlib.sha256((tmp_path / "demo.yar").read_bytes()).hexdigest()
    (tmp_path / config.YARA_APPROVED_RULES_FILE).write_text(json.dumps({"demo.yar": digest}))
    approved = yara_scanner.scan_bytes(data)
    assert approved["status"] == "DETECTED" and approved["confirmed"] is True
    assert approved["matches"][0]["rule_version"] == "3" and approved["matches"][0]["offsets"]
    assert yara_scanner.scan_bytes(make_png())["status"] == "CLEAN"


def test_rescan_with_other_sensitivity_stores_each_profile(session, engines):
    from database.models import ScanProfile
    from upload import upload_manager
    out = upload_manager.process_batch(session, [("a.png", "image/png", make_png())], "LOW", engines)[0]
    upload_manager.scan_upload(session, out["upload"], "HIGH", engines)
    profiles = session.query(ScanProfile).order_by(ScanProfile.id).all()
    assert [p.sensitivity for p in profiles] == ["LOW", "HIGH"]
    assert all(p.analyzer_version == config.ANALYZER_VERSION and p.applied_thresholds for p in profiles)
