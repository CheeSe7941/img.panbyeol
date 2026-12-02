"""격리 디코딩 작업자 [1-10-2, 1-10-3]. image_rebuilder가 별도 프로세스로 실행한다.

사용법: python rebuild_worker.py <입력> <출력> <형식> <정책> <최대픽셀> <최대프레임> <최대총픽셀>
입력 파일을 읽기만 하고, 디코딩한 픽셀로 새 파일을 만든다. 원본의 추가 바이트는 복사하지 않는다.
이 스크립트는 프로젝트 코드를 import 하지 않는다(Pillow만 사용).
"""
import json
import sys


def main(argv) -> int:
    src, dst, fmt, policy = argv[1:5]
    max_pixels, max_frames, max_total = (int(v) for v in argv[5:8])
    from PIL import Image
    Image.MAX_IMAGE_PIXELS = None
    im = Image.open(src)
    if im.format != fmt:
        raise ValueError("형식 불일치")
    if im.width * im.height > max_pixels:
        raise ValueError("픽셀 제한 초과")
    kept = {}
    if policy == "allowlist":      # 허용 목록: 색상 프로파일과 해상도 정보만 보존
        for key in ("icc_profile", "dpi"):
            if im.info.get(key):
                kept[key] = im.info[key]
    summary = {"format": fmt, "policy": policy, "kept_metadata": sorted(kept), "frames": 1}

    def clean(frame):
        has_alpha = frame.mode in ("RGBA", "LA", "PA") or "transparency" in frame.info
        frame = frame.convert("RGBA" if has_alpha else "RGB")
        return Image.frombytes(frame.mode, frame.size, frame.tobytes())   # 픽셀만 가진 새 이미지

    if fmt == "GIF":
        frames, durations, total = [], [], 0
        loop = im.info.get("loop")
        index = 0
        while True:
            try:
                im.seek(index)
            except EOFError:
                break
            if index >= max_frames:
                raise ValueError("프레임 제한 초과")
            total += im.width * im.height
            if total > max_total:
                raise ValueError("총 픽셀 제한 초과")
            frames.append(Image.frombytes("RGBA", im.size, im.convert("RGBA").tobytes()))
            durations.append(int(im.info.get("duration") or 0))
            index += 1
        kwargs = {"save_all": True, "append_images": frames[1:], "duration": durations, "disposal": 2}
        if loop is not None:
            kwargs["loop"] = loop
        frames[0].save(dst, "GIF", **kwargs)
        summary.update(frames=len(frames), durations=durations, loop=loop)
    elif fmt == "JPEG":
        im.load()
        out = Image.frombytes("RGB", im.size, im.convert("RGB").tobytes())
        out.save(dst, "JPEG", quality=95, **kept)
    else:
        im.load()
        clean(im).save(dst, "PNG", **kept)
    print(json.dumps(summary))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv))
    except Exception as exc:  # 오류 내용은 종류만 알린다
        print(json.dumps({"error": type(exc).__name__, "detail": str(exc)[:200]}))
        sys.exit(2)
