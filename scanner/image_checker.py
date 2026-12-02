"""이미지 기본 속성 기록 [1-16-1]. 관찰 정보이며 의심 근거가 아니다."""
from scanner.findings import make_finding


def has_alpha(im) -> bool:
    return im.mode in ("RGBA", "LA", "PA") or "transparency" in im.info


def to_array(im):
    """Pillow 이미지를 RGB 또는 RGBA NumPy 배열로 바꾼다."""
    import numpy as np
    return np.asarray(im.convert("RGBA" if has_alpha(im) else "RGB"))


def properties_finding(data: bytes, validation, frame_count: int = 1):
    return make_finding("file_properties", location="file", evidence={
        "size_bytes": len(data),
        "format": validation.signature_format,
        "width": validation.width,
        "height": validation.height,
        "mode": getattr(validation.image, "mode", None),
        "frame_count": frame_count,
    })
