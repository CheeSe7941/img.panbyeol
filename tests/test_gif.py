"""함정 테스트 12, 13, 14: 전체 프레임 분석, 프레임 제한, 큰 변화량."""
import io

import config
from scanner import pipeline, verdict
from tests.conftest import make_gif


def test_all_frames_are_analyzed(engines):
    result = pipeline.analyze_bytes(make_gif(frames=7), "a.gif", "image/gif", None, engines)
    summary = result["gif_summary"]
    assert summary["complete"] is True
    assert summary["decoded_frame_count"] == summary["structural_frame_count"] == 7
    assert [f["frame_index"] for f in result["gif_frames"]] == list(range(7))
    assert result["dna"]["frames"]["frame_count"] == 7
    assert result["final_verdict"] == verdict.SAFE


def test_frame_limit_exceeded_is_hold_without_decoding(engines, monkeypatch):
    monkeypatch.setattr(config, "MAX_GIF_FRAMES", 5)
    result = pipeline.analyze_bytes(make_gif(frames=8), "a.gif", "image/gif", None, engines)
    assert result["final_verdict"] == verdict.HOLD and result["risk_severity"] == "Unknown"
    assert any(h["code"] == "gif_frame_limit" for h in result["hold_reasons"])
    assert result["gif_summary"]["decoded_frame_count"] == 0


def test_total_pixel_limit_is_hold(engines, monkeypatch):
    monkeypatch.setattr(config, "MAX_GIF_TOTAL_PIXELS", 32 * 32 * 2)
    result = pipeline.analyze_bytes(make_gif(frames=4), "a.gif", "image/gif", None, engines)
    assert result["final_verdict"] == verdict.HOLD
    assert any(h["code"] == "gif_total_pixel_limit" for h in result["hold_reasons"])


def test_large_frame_change_and_short_duration_are_not_malicious(engines):
    from PIL import Image
    frames = [Image.new("RGB", (32, 32), c) for c in ((255, 0, 0), (0, 255, 0), (0, 0, 255), (255, 255, 255))]
    buf = io.BytesIO()
    frames[0].save(buf, "GIF", save_all=True, append_images=frames[1:], duration=20, loop=0)
    for sensitivity in ("LOW", "MEDIUM", "HIGH"):
        result = pipeline.analyze_bytes(buf.getvalue(), "flash.gif", "image/gif", sensitivity, engines)
        assert result["final_verdict"] == verdict.SAFE
        assert result["gif_frames"][1]["diff_from_previous"]["changed_ratio"] == 1.0
