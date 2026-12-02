"""RGB 변형 [1-7-1]: 선택한 픽셀의 색상값을 조금 바꾼다. 무해한 픽셀 변경만 수행한다."""
import io
import random


def save_like(im, fmt: str) -> bytes:
    buf = io.BytesIO()
    if fmt == "JPEG":
        im.convert("RGB").save(buf, "JPEG", quality=95)
    else:
        im.save(buf, "PNG")
    return buf.getvalue()


def mutate(data: bytes, fmt: str, count: int = 16, delta: int = 8, seed: int = 0):
    """무작위(시드 고정) 픽셀 count개의 RGB 값을 delta만큼 바꾼다. (새 바이트, 파라미터)."""
    from PIL import Image
    im = Image.open(io.BytesIO(data))
    im = im.convert("RGBA" if (im.mode in ("RGBA", "LA", "PA") or "transparency" in im.info) else "RGB")
    px = im.load()
    rng = random.Random(seed)
    count = max(1, min(int(count), im.width * im.height, 10000))
    delta = max(1, min(int(delta), 255))
    changed = []
    for _ in range(count):
        x, y = rng.randrange(im.width), rng.randrange(im.height)
        value = list(px[x, y])
        for c in range(3):
            value[c] = value[c] + delta if value[c] + delta <= 255 else value[c] - delta
        px[x, y] = tuple(value)
        changed.append([x, y])
    return save_like(im, fmt), {"count": count, "delta": delta, "seed": seed, "pixels": changed[:64]}
