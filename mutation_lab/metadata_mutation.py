"""메타데이터 변형 [1-7-3]: 무해한 설명 문자열을 추가하거나 메타데이터를 제거한다."""
import io

from mutation_lab.text_policy import validate_test_text

_IMAGE_DESCRIPTION = 0x010E


def mutate(data: bytes, fmt: str, mode: str = "add", text: str = None):
    from PIL import Image
    from PIL.PngImagePlugin import PngInfo
    if mode not in ("add", "strip"):
        raise ValueError("mode는 add 또는 strip만 허용합니다.")
    text = validate_test_text(text or "img.panbyeol metadata test")
    im = Image.open(io.BytesIO(data))
    buf = io.BytesIO()
    if fmt == "PNG":
        info = PngInfo()
        if mode == "add":
            info.add_text("Comment", text)
        im.save(buf, "PNG", pnginfo=info)
    elif fmt == "JPEG":
        exif = Image.Exif()
        if mode == "add":
            exif[_IMAGE_DESCRIPTION] = text
        im.convert("RGB").save(buf, "JPEG", quality=95, exif=exif.tobytes())
    elif fmt == "GIF":
        kwargs = {"save_all": True}
        if mode == "add":
            kwargs["comment"] = text.encode("ascii")
        else:
            im.info.pop("comment", None)
        im.save(buf, "GIF", **kwargs)
    else:
        raise ValueError("지원하지 않는 형식")
    return buf.getvalue(), {"mode": mode, "text": text if mode == "add" else None}
