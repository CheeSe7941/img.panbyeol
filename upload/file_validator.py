"""실제 파일 형식 검증 [1-1-7, 2-2, 2-3].

확장자, MIME, 파일 시그니처, 디코더 결과를 서로 대조한다.
사용자가 보낸 파일명과 MIME만으로 형식을 확정하지 않는다.
"""
import io
import os
from dataclasses import dataclass, field

import config
from scanner.findings import make_finding

EXTENSION_FORMATS = {".png": "PNG", ".jpg": "JPEG", ".jpeg": "JPEG", ".gif": "GIF"}
MIME_FORMATS = {"image/png": "PNG", "image/jpeg": "JPEG", "image/jpg": "JPEG", "image/gif": "GIF"}
FORMAT_EXTENSIONS = {"PNG": ".png", "JPEG": ".jpg", "GIF": ".gif"}
_GENERIC_MIMES = {"", "application/octet-stream", "binary/octet-stream"}


def sniff_signature(data: bytes):
    """파일 앞부분 바이트로 형식을 판독한다. 모르면 None."""
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "PNG"
    if data.startswith(b"\xff\xd8\xff"):
        return "JPEG"
    if data[:6] in (b"GIF87a", b"GIF89a"):
        return "GIF"
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "WEBP"
    if data.startswith(b"%PDF"):
        return "PDF"
    if data.startswith(b"MZ"):
        return "PE"
    if data.startswith(b"\x7fELF"):
        return "ELF"
    if data.startswith(b"PK\x03\x04"):
        return "ZIP"
    if data.startswith(b"BM"):
        return "BMP"
    head = data[:512].lstrip().lower()
    if head.startswith(b"<svg") or (head.startswith(b"<?xml") and b"<svg" in head):
        return "SVG"
    return None


def extension_format(filename: str):
    return EXTENSION_FORMATS.get(os.path.splitext(filename or "")[1].lower())


def mime_format(mime: str):
    return MIME_FORMATS.get((mime or "").split(";")[0].strip().lower())


@dataclass
class ValidationResult:
    signature_format: str = None
    extension_format: str = None
    mime_format: str = None
    decoder_format: str = None
    width: int = 0
    height: int = 0
    image: object = None            # 디코딩에 성공한 Pillow 이미지(GIF는 첫 프레임)
    findings: list = field(default_factory=list)
    hold_reasons: list = field(default_factory=list)


def validate(data: bytes, filename: str, mime: str = None) -> ValidationResult:
    from PIL import Image

    res = ValidationResult(
        signature_format=sniff_signature(data),
        extension_format=extension_format(filename),
        mime_format=mime_format(mime),
    )
    declared = {
        "extension": os.path.splitext(filename or "")[1].lower(),
        "declared_mime": (mime or ""),
        "signature": res.signature_format,
    }
    if res.signature_format not in config.ALLOWED_FORMATS:
        res.findings.append(make_finding(
            "unsupported_format", location="offset 0",
            evidence={**declared, "head_hex": data[:16].hex()},
            detail=f"판독 형식: {res.signature_format or '알 수 없음'}"))
        return res

    Image.MAX_IMAGE_PIXELS = None  # 아래에서 프로젝트 제한(MAX_IMAGE_PIXELS)으로 직접 검사한다
    try:
        im = Image.open(io.BytesIO(data))
        res.decoder_format = im.format
        res.width, res.height = im.size
    except Exception as exc:  # 디코더가 헤더조차 읽지 못함
        res.findings.append(make_finding(
            "decode_error", location="header", evidence={**declared, "error": type(exc).__name__},
            detail="디코더가 파일 헤더를 읽지 못함"))
        return res

    mime_known = (mime or "").split(";")[0].strip().lower() not in _GENERIC_MIMES
    mismatches = []
    if res.extension_format != res.signature_format:
        mismatches.append("확장자")
    if mime_known and res.mime_format != res.signature_format:
        mismatches.append("MIME")
    if res.decoder_format != res.signature_format:
        mismatches.append("디코더")
    if mismatches:
        res.findings.append(make_finding(
            "format_mismatch", location="offset 0",
            evidence={**declared, "decoder": res.decoder_format, "mismatched": mismatches},
            detail=f"시그니처는 {res.signature_format}, 불일치 항목: {', '.join(mismatches)}"))

    if res.width * res.height > config.MAX_IMAGE_PIXELS:
        res.hold_reasons.append({
            "code": "image_pixel_limit",
            "detail": f"{res.width}x{res.height} 픽셀이 MAX_IMAGE_PIXELS({config.MAX_IMAGE_PIXELS})를 초과"})
        return res

    try:
        im.load()
    except Exception as exc:
        res.findings.append(make_finding(
            "decode_error", location="image data", evidence={**declared, "error": type(exc).__name__},
            detail="픽셀 데이터 디코딩 실패"))
        return res
    res.image = im
    return res
