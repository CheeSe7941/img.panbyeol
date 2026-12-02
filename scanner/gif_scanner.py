"""GIF 시간 기반 포렌식 [1-5, 2-9].

모든 프레임을 디코딩한다. 첫 프레임만 보고 전체 검사를 완료했다고 하지 않는다.
프레임 수·총 픽셀·처리시간 제한을 넘으면 무한 처리하지 않고 분석 보류로 끝낸다.
프레임 번호는 0부터 시작한다.
"""
import io
import time

import config
from scanner import color_dna_analyzer
from scanner.findings import make_finding


def _frame_diff(prev, cur):
    """연속 프레임의 변화량. OpenCV가 있으면 사용하고 없으면 NumPy로 계산한다."""
    import numpy as np
    try:
        import cv2
        diff = cv2.absdiff(prev, cur)
    except ImportError:
        diff = np.abs(prev.astype(np.int16) - cur.astype(np.int16)).astype(np.uint8)
    changed = diff.max(axis=2) > 0
    result = {"changed_ratio": round(float(changed.mean()), 6),
              "mean_abs_diff": round(float(diff.mean()), 4), "changed_bbox": None}
    if changed.any():
        ys, xs = np.nonzero(changed)
        result["changed_bbox"] = [int(xs.min()), int(ys.min()), int(xs.max()) + 1, int(ys.max()) + 1]
    return result


def precheck(structure):
    """디코딩 전에 구조 정보만으로 자원 제한을 확인한다. 보류 사유 목록을 돌려준다."""
    hold = []
    count = len(structure.gif_frames)
    if count > config.MAX_GIF_FRAMES:
        hold.append({"code": "gif_frame_limit",
                     "detail": f"프레임 {count}개가 MAX_GIF_FRAMES({config.MAX_GIF_FRAMES})를 초과"})
    if structure.gif_canvas:
        total = structure.gif_canvas[0] * structure.gif_canvas[1] * max(count, 1)
        if total > config.MAX_GIF_TOTAL_PIXELS:
            hold.append({"code": "gif_total_pixel_limit",
                         "detail": f"총 디코딩 픽셀 {total}이 MAX_GIF_TOTAL_PIXELS"
                                   f"({config.MAX_GIF_TOTAL_PIXELS})를 초과"})
    return hold


def scan(data: bytes, structure, deadline: float):
    """(프레임 목록, 요약, finding 목록, 보류 사유 목록)을 돌려준다."""
    import numpy as np
    from PIL import Image

    frames, findings = [], []
    hold = precheck(structure)
    summary = {"frame_index_base": 0, "structural_frame_count": len(structure.gif_frames),
               "decoded_frame_count": 0, "total_decoded_pixels": 0, "complete": False,
               "canvas": list(structure.gif_canvas or ()), "global_palette_colors": structure.gif_global_palette,
               "loop": structure.gif_loop}
    if hold:
        return frames, summary, findings, hold

    canvas_w, canvas_h = structure.gif_canvas or (0, 0)
    for idx, fr in enumerate(structure.gif_frames):
        if fr["width"] == 0 or fr["height"] == 0 or fr["x"] + fr["width"] > canvas_w \
                or fr["y"] + fr["height"] > canvas_h:
            findings.append(make_finding(
                "gif_frame_anomaly", location=f"frame {idx} (offset {fr['offset']})",
                evidence={"frame_index": idx, "frame_rect": [fr["x"], fr["y"], fr["width"], fr["height"]],
                          "canvas": [canvas_w, canvas_h]},
                detail="프레임 영역이 캔버스를 벗어나거나 크기가 0"))

    try:
        import imagehash
    except ImportError:
        imagehash = None

    im = Image.open(io.BytesIO(data))
    prev = None
    index = 0
    frame_chunks = []
    while True:
        if time.monotonic() > deadline:
            hold.append({"code": "scan_timeout",
                         "detail": f"GIF 프레임 {index} 처리 중 제한시간({config.SCAN_TIMEOUT_SECONDS}초) 초과"})
            break
        if index >= config.MAX_GIF_FRAMES:
            # 구조 파싱이 놓친 프레임이 있더라도 무제한 디코딩하지 않는다.
            try:
                im.seek(index)
                hold.append({"code": "gif_frame_limit",
                             "detail": f"프레임 수가 MAX_GIF_FRAMES({config.MAX_GIF_FRAMES})를 초과"})
            except EOFError:
                summary["complete"] = True
            break
        try:
            im.seek(index)
        except EOFError:
            summary["complete"] = True
            break
        except Exception as exc:
            hold.append({"code": "gif_frame_error", "detail": f"프레임 {index} 탐색 오류: {type(exc).__name__}"})
            break
        try:
            rgba = im.convert("RGBA")
            cur = np.ascontiguousarray(np.asarray(rgba))
        except Exception as exc:
            hold.append({"code": "gif_frame_error", "detail": f"프레임 {index} 디코딩 오류: {type(exc).__name__}"})
            break
        summary["total_decoded_pixels"] += cur.shape[0] * cur.shape[1]
        if summary["total_decoded_pixels"] > config.MAX_GIF_TOTAL_PIXELS:
            hold.append({"code": "gif_total_pixel_limit",
                         "detail": f"총 디코딩 픽셀이 MAX_GIF_TOTAL_PIXELS({config.MAX_GIF_TOTAL_PIXELS})를 초과"})
            break
        st = structure.gif_frames[index] if index < len(structure.gif_frames) else {}
        local = st.get("local_palette", 0)
        duration = im.info.get("duration")
        frame = {
            "frame_index": index,
            "frame_hash": str(imagehash.phash(rgba)) if imagehash and config.ENABLE_PHASH else None,
            "width": st.get("width", cur.shape[1]), "height": st.get("height", cur.shape[0]),
            "x": st.get("x", 0), "y": st.get("y", 0),
            "duration": duration,
            "disposal": st.get("disposal", getattr(im, "disposal_method", None)),
            "transparent": st.get("transparent", False),
            "palette_summary": {"type": "local" if local else "global",
                                "colors": local or structure.gif_global_palette,
                                "used_colors": int(np.unique(cur.reshape(-1, 4).view(np.uint32)).size)},
            "diff_from_previous": _frame_diff(prev, cur) if prev is not None and prev.shape == cur.shape else None,
        }
        if not duration:
            findings.append(make_finding(
                "gif_zero_duration", location=f"frame {index}", evidence={"frame_index": index,
                                                                           "duration": duration}))
        frames.append(frame)
        frame_chunks.append(color_dna_analyzer.extract_lsb_bytes(cur, config.GIF_FRAME_CHUNK_BYTES))
        prev = cur
        index += 1

    summary["decoded_frame_count"] = len(frames)
    marker = config.GIF_FRAME_TEST_MARKER.encode("ascii")
    joined = b"".join(frame_chunks)
    if joined.startswith(marker):
        body = joined[len(marker):].split(b"\x00")[0]
        used = -(-(len(marker) + len(body) + 1) // config.GIF_FRAME_CHUNK_BYTES)
        findings.append(make_finding(
            "gif_frame_test_marker", location=f"frame 0 ~ {used - 1} (프레임당 {config.GIF_FRAME_CHUNK_BYTES}바이트, RGB LSB)",
            evidence={"marker": config.GIF_FRAME_TEST_MARKER, "frames_used": list(range(used)),
                      "test_text": "".join(chr(b) if 32 <= b < 127 else "." for b in body)},
            detail=f"프레임 {used}개에 나뉘어 기록된 테스트 마커 확인"))
    if summary["complete"] and structure.end_offset is not None \
            and len(frames) != len(structure.gif_frames):
        findings.append(make_finding(
            "gif_frame_anomaly", location="frame count",
            evidence={"structural_frame_count": len(structure.gif_frames), "decoded_frame_count": len(frames)},
            detail="구조상 프레임 수와 디코딩된 프레임 수가 다름"))
    return frames, summary, findings, hold
