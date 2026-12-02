"""기법별 예시 9종과 검사 과정 표."""
import json
import pathlib

import pytest

from dashboard import presenter
from scanner import pipeline
from tools import make_samples
from tests.conftest import make_jpeg, make_png

ROOT = pathlib.Path(__file__).resolve().parent.parent
EXPECTED = {
    "1-1": ("lsb", "lsb_test_marker"), "1-2": ("rgb", "rgb_test_marker"),
    "1-3": ("alpha", "alpha_test_marker"), "1-4": ("gif", "gif_frame_test_marker"),
    "2-1": ("metadata", "metadata_suspicious_string"), "2-2": ("binary", "trailing_data"),
    "2-3": ("signature", "format_mismatch"), "2-4": ("structure", None),
    "3-1": ("web", "xss_pattern_in_filename"),
}


def _run(number, kind, engines):
    data, filename, upload_name = make_samples.build_technique(number, kind, 2)
    result = pipeline.analyze_bytes(data, upload_name or filename, None, "MEDIUM", engines)
    report = presenter.analysis_steps(result["format"], result["raw_findings"], result["dna"],
                                      result["hold_reasons"], result["engine_results"])
    return result, {s["key"]: s for s in report["steps"]}, report


@pytest.mark.parametrize("kind", ["dot", "image2d", "gif"])
@pytest.mark.parametrize("number", sorted(EXPECTED))
def test_each_technique_sample_is_reported_by_its_module(number, kind, engines):
    module, finding = EXPECTED[number]
    result, steps, _ = _run(number, kind, engines)
    # 악성코드 확정이 아니다. 잘린 GIF는 프레임을 끝까지 못 읽어 분석 보류가 될 수 있다.
    assert result["final_verdict"] in ("취약 의심", "비정상") + (("분석 보류",) if number == "2-4" else ())
    assert steps[module]["status"] == "found"
    assert steps[module]["found"] and steps[module]["action"]
    tips = steps[module]["tips"]                                 # 왜 취약한지 + 무엇을 하면 좋은지
    assert tips and all(t["why"] and t["do"] for t in tips)
    if finding:
        assert finding in {f["finding_type"] for f in result["raw_findings"]}


def test_every_scoring_rule_has_a_tip():
    from scanner.findings import RULES, INFO
    assert {k for k, r in RULES.items() if r.strength != INFO} <= set(presenter.TIPS)


def test_unsupported_analysis_is_marked_not_applicable(engines):
    def steps_for(data, name):
        r = pipeline.analyze_bytes(data, name, None, "MEDIUM", engines)
        return {s["key"]: s["status"] for s in presenter.analysis_steps(
            r["format"], r["raw_findings"], r["dna"], r["hold_reasons"], r["engine_results"])["steps"]}
    jpg = steps_for(make_jpeg(), "a.jpg")
    assert jpg["alpha"] == "na" and jpg["gif"] == "na" and jpg["lsb"] == "limited"
    png = steps_for(make_png(), "a.png")
    assert png["gif"] == "na" and png["lsb"] == "clean" and png["signature"] == "clean"


def test_samples_index_has_ten_per_technique_and_style():
    from collections import Counter
    index = json.loads((ROOT / "samples" / "index.json").read_text(encoding="utf-8"))
    counts = Counter((e["technique"].split()[0], e["style"]) for e in index if e["kind"] == "technique")
    assert len(counts) == len(EXPECTED) * 3 and set(counts.values()) == {10}
