"""Frame DNA [1-3-6, 1-5-7]: GIF 프레임별 디코딩 이미지 해시와 속성 (파일 SHA-256이 아니다)."""


def build(frames: list, summary: dict) -> dict:
    """gif_scanner.scan 결과에서 비교용 Frame DNA를 만든다. 프레임 번호는 0부터 시작한다."""
    return {
        "frame_index_base": 0,
        "frame_count": len(frames),
        "complete": bool(summary.get("complete")),
        "loop": summary.get("loop"),
        "frames": [{"frame_index": f["frame_index"], "frame_hash": f["frame_hash"],
                    "width": f["width"], "height": f["height"], "duration": f["duration"],
                    "disposal": f["disposal"], "palette_colors": f["palette_summary"]["colors"],
                    "used_colors": f["palette_summary"]["used_colors"]} for f in frames],
    }


def changed_frames(frames: list) -> list:
    """직전 프레임과 달라진 프레임 번호와 변화 위치 [보고서 표시용]."""
    out = []
    for f in frames:
        d = f.get("diff_from_previous")
        if d and d["changed_ratio"] > 0:
            out.append({"frame_index": f["frame_index"], "changed_ratio": d["changed_ratio"],
                        "changed_bbox": d["changed_bbox"]})
    return out
