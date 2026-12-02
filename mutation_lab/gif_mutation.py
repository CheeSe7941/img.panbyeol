"""GIF 변형 [1-7-6]: 프레임 순서·지속시간·팔레트를 정상 범위에서 바꾼다."""
import io

import config


def _load_frames(data: bytes):
    from PIL import Image
    im = Image.open(io.BytesIO(data))
    frames, durations = [], []
    for index in range(config.MAX_GIF_FRAMES + 1):
        try:
            im.seek(index)
        except EOFError:
            break
        if index >= config.MAX_GIF_FRAMES:
            raise ValueError("프레임 수가 MAX_GIF_FRAMES를 초과합니다.")
        frames.append(im.convert("RGBA"))
        durations.append(int(im.info.get("duration") or 100))
    return frames, durations, im.info.get("loop")


def mutate(data: bytes, mode: str = "reverse", duration_ms: int = 120, colors: int = 16):
    if mode not in ("reverse", "duration", "palette"):
        raise ValueError("mode는 reverse, duration, palette 중 하나여야 합니다.")
    frames, durations, loop = _load_frames(data)
    params = {"mode": mode, "frame_count": len(frames)}
    if mode == "reverse":
        frames, durations = frames[::-1], durations[::-1]
    elif mode == "duration":
        duration_ms = max(20, min(int(duration_ms), 5000))
        durations = [duration_ms] * len(frames)
        params["duration_ms"] = duration_ms
    else:
        colors = max(2, min(int(colors), 256))
        frames = [f.convert("RGB").quantize(colors=colors) for f in frames]
        params["colors"] = colors
    buf = io.BytesIO()
    kwargs = {"save_all": True, "append_images": frames[1:], "duration": durations, "disposal": 2}
    if loop is not None:
        kwargs["loop"] = loop
    frames[0].save(buf, "GIF", **kwargs)
    return buf.getvalue(), params
