"""Image DNA 비교 [2-8]. 차이를 설명할 뿐 악성 판정을 내리지 않는다."""
import config


def hamming_hex(a: str, b: str):
    """16진수 해시 문자열 두 개의 해밍 거리. 비교할 수 없으면 None."""
    if not a or not b or len(a) != len(b):
        return None
    return bin(int(a, 16) ^ int(b, 16)).count("1")


def compare(dna_a: dict, dna_b: dict) -> dict:
    """두 DNA(dict)의 차이 요약. SHA-256 동일 여부, pHash 거리, 색상·메타데이터·프레임 차이."""
    sha_a = (dna_a.get("binary") or {}).get("sha256")
    sha_b = (dna_b.get("binary") or {}).get("sha256")
    va, vb = dna_a.get("visual") or {}, dna_b.get("visual") or {}
    ca, cb = dna_a.get("color") or {}, dna_b.get("color") or {}
    ma, mb = dna_a.get("metadata") or {}, dna_b.get("metadata") or {}
    fa, fb = dna_a.get("frames") or {}, dna_b.get("frames") or {}
    distance = hamming_hex(va.get("phash"), vb.get("phash"))
    limit = config.HEURISTIC_THRESHOLDS["phash_similar_max_distance"]
    identical = bool(sha_a) and sha_a == sha_b
    notes = []
    if identical:
        notes.append("SHA-256 동일: 바이트 단위로 같은 파일이다.")
    else:
        notes.append("SHA-256 상이: 파일 바이트가 다르다. 이것만으로 악성 판정을 하지 않는다.")
    similar = distance is not None and distance <= limit
    if similar and not identical:
        notes.append("Perceptual Hash 유사: 시각적으로 유사할 수 있는 후보다. 원본·파생 관계를 확정하지 않는다.")

    result = {
        "binary_identical": identical,
        "phash_distance": distance,
        "similar_candidate": similar,
        "dimensions_changed": (va.get("width"), va.get("height")) != (vb.get("width"), vb.get("height")),
        "color_changed": None, "metadata_changed": None, "frames": None, "notes": notes,
    }
    if ca and cb:
        mean_delta = {ch: round(cb["channels"][ch]["mean"] - ca["channels"][ch]["mean"], 4) for ch in "RGB"}
        result["color_changed"] = {
            "unique_colors_delta": cb.get("unique_colors", 0) - ca.get("unique_colors", 0),
            "channel_mean_delta": mean_delta,
            "changed": ca.get("unique_colors") != cb.get("unique_colors") or any(mean_delta.values())
                       or ca.get("channels") != cb.get("channels"),
        }
    if ma or mb:
        keys_a, keys_b = set(ma.get("info_keys", [])), set(mb.get("info_keys", []))
        text_a, text_b = set((ma.get("text") or {})), set((mb.get("text") or {}))
        result["metadata_changed"] = {
            "changed": ma.get("digest") != mb.get("digest"),
            "removed_keys": sorted((keys_a - keys_b) | (text_a - text_b)),
            "added_keys": sorted((keys_b - keys_a) | (text_b - text_a)),
            "bytes_delta": mb.get("total_metadata_bytes", 0) - ma.get("total_metadata_bytes", 0),
        }
        if result["metadata_changed"]["changed"]:
            notes.append("Metadata DNA 변경: 메타데이터가 달라졌다. 변경 자체는 악성 근거가 아니다.")
    if fa or fb:
        la, lb = fa.get("frames", []), fb.get("frames", [])
        changed = [i for i, (x, y) in enumerate(zip(la, lb))
                   if x["frame_hash"] != y["frame_hash"] or x["duration"] != y["duration"]]
        result["frames"] = {
            "frame_index_base": 0,
            "count_a": len(la), "count_b": len(lb),
            "changed_frame_indexes": changed,
            "durations_equal": [x["duration"] for x in la] == [y["duration"] for y in lb],
        }
    return result


def pixel_diff(im_a, im_b) -> dict:
    """두 이미지의 픽셀 차이 [1-11-1]. 크기가 다르면 비교하지 않는다."""
    import numpy as np
    if im_a.size != im_b.size:
        return {"comparable": False, "reason": "이미지 크기가 다름",
                "size_a": list(im_a.size), "size_b": list(im_b.size)}
    a = np.asarray(im_a.convert("RGBA")).astype(np.int16)
    b = np.asarray(im_b.convert("RGBA")).astype(np.int16)
    diff = np.abs(a - b)
    changed = diff.max(axis=2) > 0
    out = {"comparable": True, "changed_pixels": int(changed.sum()), "total_pixels": int(changed.size),
           "max_abs_diff": int(diff.max()), "changed_bbox": None}
    if changed.any():
        ys, xs = np.nonzero(changed)
        out["changed_bbox"] = [int(xs.min()), int(ys.min()), int(xs.max()) + 1, int(ys.max()) + 1]
    return out


def pixel_diff_map(im_a, im_b):
    """변경 픽셀 위치 지도(PNG 바이트). Matplotlib으로 그린다. 비교할 수 없으면 None."""
    import io
    import numpy as np
    if im_a.size != im_b.size:
        return None
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    a = np.asarray(im_a.convert("RGBA")).astype(np.int16)
    b = np.asarray(im_b.convert("RGBA")).astype(np.int16)
    diff = np.abs(a - b).max(axis=2)
    fig, ax = plt.subplots(figsize=(5, 5), dpi=100)
    shown = ax.imshow(diff, cmap="magma", vmin=0, vmax=255, interpolation="nearest")
    ax.set_title("Pixel difference map (max channel |a-b|)")
    fig.colorbar(shown, ax=ax, fraction=0.046)
    buf = io.BytesIO()
    fig.savefig(buf, format="png", bbox_inches="tight")
    plt.close(fig)
    return buf.getvalue()
