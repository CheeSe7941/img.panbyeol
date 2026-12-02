"""예시 이미지 생성기.  실행: .venv/bin/python -m tools.make_samples

만드는 것 (모두 이 스크립트가 직접 그린 그림이라 저작권 문제가 없다):
- samples/techniques/  기법별 예시: 기법 9종 × (도트·2D 그림·GIF) × 10장 = 270장 (모두 무해)
- samples/normal/      정상 예시: 도트 10, 2D 그림 10, GIF 10
- samples/test_cases/  탐지 테스트용 예시 30개 (도트 10, 2D 10, GIF 10)
- samples/engine_test/ 백신 연동 확인용 EICAR 표준 테스트 파일 (이미지가 아닌 별도 텍스트 파일)

'탐지 테스트용 예시'는 실제 악성코드가 아니다. 무해한 테스트 문자열·메타데이터·픽셀·구조 변형만으로
각 탐지 규칙(파일 끝 추가 데이터, LSB 마커, 확장자 위장, 손상 등)이 동작하는지 확인하기 위한 파일이다.
실제 악성코드나 실행 페이로드는 만들지 않는다 [설계서 1-7-9].
"""
import io
import json
import math
import random
import shutil
import struct
import zipfile
import zlib

from PIL import Image, ImageDraw
from PIL.PngImagePlugin import PngInfo

import config
from mutation_lab import (channel_test_generator, gif_mutation, lsb_test_generator, metadata_mutation, rgb_mutation,
                          trailing_data_test)
from scanner import admission, color_dna_analyzer, pipeline

OUT = config.BASE_DIR / "samples"
HARMLESS_SCRIPT_TEXT = "<script>alert('img.panbyeol harmless text test')</script>"


def _png(im, **kw) -> bytes:
    buf = io.BytesIO()
    im.save(buf, "PNG", **kw)
    return buf.getvalue()


# ---------- 정상 원본 (번호마다 서로 다른 그림이 나온다) ----------
OUTLINE = (28, 28, 44)
TEMPLATES = {      # '#'=몸, '+'=포인트
    "heart": [".##...##.", "####.####", "#+#######", "#########", ".#######.", "..#####..", "...###...", "....#...."],
    "sword": ["......++", ".....+++", "....+++.", "...+++..", "#.+++...", "##++....", ".##.....", "#.##...."],
    "potion": ["..####..", "...++...", "...##...", "..####..", ".#++###.", "#+#####.", "#######.", ".#####.."],
    "mushroom": ["..####..", ".#+##+#.", "##+###+#", "########", "..++++..", "..+..+..", "..+..+..", "..++++.."],
    "tree": ["...##...", "..####..", ".##+###.", "###+####", ".######.", "...++...", "...++...", "..++++.."],
    "house": ["...##...", "..####..", ".######.", "########", ".+++++#.", ".+##+++.", ".+##+#+.", ".+++++#."],
    "star": ["....#....", "....#....", "...###...", "#########", ".###+###.", "..#####..", "..##.##..", ".##...##.", ".#.....#."],
    "ghost": [".#####.", "#######", "#+##+##", "#+##+##", "#######", "#######", "#######", "#.#.#.#"],
    "fish": ["........#", ".####..##", "#+#####+#", "########.", "#######+#", ".####..##", "........#"],
    "key": ["..###...", ".#+.+#..", ".#+.+#..", "..###...", "...#....", "...##...", "...#....", "...##..."],
}


def _hsv(h, s, v):
    i, f = int(h * 6) % 6, h * 6 - int(h * 6)
    p, q, t = v * (1 - s), v * (1 - f * s), v * (1 - (1 - f) * s)
    r, g, b = [(v, t, p), (q, v, p), (p, v, t), (p, q, v), (t, p, v), (v, p, q)][i]
    return int(r * 255), int(g * 255), int(b * 255)


def sprite_colors(seed: int):
    rng = random.Random(seed * 7 + 1)
    h = rng.random()
    return _hsv(h, rng.uniform(0.5, 0.85), rng.uniform(0.8, 1.0)), _hsv((h + rng.uniform(0.3, 0.6)) % 1, 0.8, rng.uniform(0.4, 0.7))


def sprite_cells(seed: int):
    """도트 그림의 칸 배열 (0=투명, 1=몸, 2=포인트, 3=외곽선). seed마다 종류·크기·모양이 달라진다."""
    rng = random.Random(seed)
    style = seed % 4
    if style == 2:      # 물건 모양 (좌우 반전·포인트 위치가 seed마다 다름)
        rows = TEMPLATES[sorted(TEMPLATES)[(seed // 4) % len(TEMPLATES)]]
        cells = [[{"#": 1, "+": 2}.get(c, 0) for c in row] for row in rows]
        if rng.random() < 0.5:
            cells = [row[::-1] for row in cells]
        for _ in range(rng.randrange(1, 4)):      # 반짝임 한두 칸
            y, x = rng.randrange(len(cells)), rng.randrange(len(cells[0]))
            if cells[y][x] == 1:
                cells[y][x] = 2
        width = max(len(cells), len(cells[0]))
        cells = [row + [0] * (width - len(row)) for row in cells] + [[0] * width for _ in range(width - len(cells))]
    else:               # 좌우 대칭 캐릭터
        grid = (8, 12, 8, 10)[style]
        density = rng.uniform(0.25, 0.45)
        cells = [[0] * grid for _ in range(grid)]
        for y in range(grid):
            for x in range(grid // 2):
                edge = y in (0, grid - 1) and x == 0
                value = 0 if edge or rng.random() < density else (2 if rng.random() < 0.2 else 1)
                cells[y][x] = cells[y][grid - 1 - x] = value
        eye = grid // 4
        cells[eye][eye] = cells[eye][grid - 1 - eye] = 2
    if style in (1, 2):  # 외곽선
        size = len(cells)
        padded = [[0] * (size + 2)] + [[0] + row + [0] for row in cells] + [[0] * (size + 2)]
        for y in range(size + 2):
            for x in range(size + 2):
                if padded[y][x] == 0 and any(
                        0 <= y + dy < size + 2 and 0 <= x + dx < size + 2 and padded[y + dy][x + dx] in (1, 2)
                        for dy, dx in ((1, 0), (-1, 0), (0, 1), (0, -1))):
                    padded[y][x] = 3
        cells = padded
    return cells


def draw_sprite(seed: int, box: int = 128, offset=(0, 0), canvas=None):
    """box×box 안에 도트 그림을 그린다. canvas가 없으면 투명 배경의 새 RGBA 이미지를 만든다."""
    cells = sprite_cells(seed)
    body, accent = sprite_colors(seed)
    scale = box // len(cells)
    im = canvas or Image.new("RGBA", (box, box), (0, 0, 0, 0))
    d = ImageDraw.Draw(im)
    pad = (box - scale * len(cells)) // 2
    ox, oy = offset[0] + pad, offset[1] + pad
    shade = seed % 4 == 3
    for y, row in enumerate(cells):
        for x, v in enumerate(row):
            if v:
                color = (None, body, accent, OUTLINE)[v]
                if shade and v == 1 and y >= len(cells) * 2 // 3:      # 아래쪽 음영
                    color = tuple(c * 3 // 4 for c in color)
                d.rectangle([ox + x * scale, oy + y * scale, ox + (x + 1) * scale - 1, oy + (y + 1) * scale - 1],
                            fill=color + ((255,) if im.mode == "RGBA" else ()))
    return im


def make_dot(i: int) -> bytes:
    return _png(draw_sprite(100 + i))


def _scene_landscape(d, rng, S):
    top = (rng.randrange(60, 140), rng.randrange(120, 200), 255)
    bottom = (255, rng.randrange(170, 230), rng.randrange(120, 200))
    for y in range(S):
        t = y / S
        d.line([(0, y), (S, y)], fill=tuple(int(top[c] * (1 - t) + bottom[c] * t) for c in range(3)))
    sx, sy = rng.randrange(80, 430), rng.randrange(60, 200)
    d.ellipse([sx - 50, sy - 50, sx + 50, sy + 50], fill=(255, 240, 150, 255))
    for k in range(3):
        cx, w = rng.randrange(0, S), rng.randrange(300, 520)
        d.ellipse([cx - w, 330 + 40 * k, cx + w, 900], fill=(40 + 30 * k, 140 - 25 * k, 70 + 10 * k, 255))
    for _ in range(rng.randrange(2, 6)):
        cx, cy = rng.randrange(40, 470), rng.randrange(40, 220)
        for dx in (-28, 0, 28):
            d.ellipse([cx + dx - 30, cy - 18, cx + dx + 30, cy + 18], fill=(255, 255, 255, 215))


def _scene_circles(d, rng, S):
    base = rng.randrange(200, 245)
    d.rectangle([0, 0, S, S], fill=(base, base, 240, 255))
    for _ in range(rng.randrange(8, 20)):
        cx, cy, r = rng.randrange(S), rng.randrange(S), rng.randrange(40, 150)
        d.ellipse([cx - r, cy - r, cx + r, cy + r],
                  fill=(rng.randrange(256), rng.randrange(256), rng.randrange(256), 120))


def _scene_planet(d, rng, S):
    d.rectangle([0, 0, S, S], fill=(rng.randrange(5, 30), rng.randrange(5, 30), rng.randrange(30, 70), 255))
    for _ in range(120):
        x, y = rng.randrange(S), rng.randrange(S)
        d.ellipse([x, y, x + 2, y + 2], fill=(255, 255, 255, rng.randrange(120, 255)))
    r, cx, cy = rng.randrange(90, 160), rng.randrange(200, 312), rng.randrange(200, 312)
    col = (rng.randrange(120, 255), rng.randrange(90, 200), rng.randrange(80, 255))
    d.ellipse([cx - r * 2, cy - 20, cx + r * 2, cy + 20], fill=(230, 220, 180, 150))
    d.ellipse([cx - r, cy - r, cx + r, cy + r], fill=col + (255,))
    for k in range(5):
        y0 = cy - r + (k + 1) * r * 2 // 6
        d.arc([cx - r, y0 - 30, cx + r, y0 + 30], 0, 180, fill=(255, 255, 255, 60), width=6)


def _scene_city(d, rng, S):
    sky = _hsv(rng.uniform(0.55, 0.8), 0.6, 0.35)
    for y in range(S):
        t = y / S
        d.line([(0, y), (S, y)], fill=tuple(int(c * (1 - t) + w * t) for c, w in zip(sky, (250, 150, 110))))
    mx, my = rng.randrange(60, 450), rng.randrange(50, 150)
    d.ellipse([mx - 36, my - 36, mx + 36, my + 36], fill=(250, 245, 220, 255))
    x = 0
    while x < S:
        w, h = rng.randrange(40, 90), rng.randrange(120, 380)
        shade = rng.randrange(15, 50)
        d.rectangle([x, S - h, x + w, S], fill=(shade, shade, shade + 20, 255))
        for wy in range(S - h + 12, S - 10, 26):
            for wx in range(x + 8, x + w - 12, 18):
                if rng.random() < 0.55:
                    d.rectangle([wx, wy, wx + 8, wy + 12], fill=(255, 220, 120, 255))
        x += w + rng.randrange(0, 8)


def _scene_sea(d, rng, S):
    horizon = rng.randrange(200, 300)
    warm = _hsv(rng.uniform(0.0, 0.12), 0.7, 1.0)
    for y in range(horizon):
        t = y / horizon
        d.line([(0, y), (S, y)], fill=tuple(int(a * (1 - t) + b * t) for a, b in zip((70, 60, 130), warm)))
    sx = rng.randrange(120, 400)
    d.ellipse([sx - 60, horizon - 60, sx + 60, horizon + 60], fill=(255, 235, 170, 255))
    d.rectangle([0, horizon, S, S], fill=(20, rng.randrange(70, 110), rng.randrange(130, 180), 255))
    for _ in range(60):
        y = rng.randrange(horizon + 6, S)
        x, w = rng.randrange(S), rng.randrange(20, 90)
        d.line([(x, y), (x + w, y)], fill=(255, 255, 255, rng.randrange(60, 160)), width=3)
    bx, by = rng.randrange(60, 440), rng.randrange(horizon + 30, S - 60)
    d.polygon([(bx - 40, by), (bx + 40, by), (bx + 26, by + 20), (bx - 26, by + 20)], fill=(90, 50, 30, 255))
    d.polygon([(bx, by - 70), (bx, by - 4), (bx + 44, by - 4)], fill=(245, 245, 245, 255))


def _scene_pattern(d, rng, S):
    colors = [_hsv((rng.random() + k * 0.17) % 1, 0.6, 0.9) for k in range(4)]
    n = rng.choice([4, 6, 8])
    step = S // n
    for gy in range(n):
        for gx in range(n):
            x, y = gx * step, gy * step
            d.rectangle([x, y, x + step, y + step], fill=colors[(gx + gy) % 2] + (255,))
            shape = rng.randrange(3)
            c = colors[2 + (gx * gy) % 2] + (255,)
            if shape == 0:
                d.polygon([(x, y), (x + step, y), (x, y + step)], fill=c)
            elif shape == 1:
                d.ellipse([x + step // 5, y + step // 5, x + step * 4 // 5, y + step * 4 // 5], fill=c)
            else:
                d.polygon([(x + step // 2, y), (x + step, y + step // 2), (x + step // 2, y + step), (x, y + step // 2)], fill=c)


def _scene_flower(d, rng, S):
    d.rectangle([0, 0, S, S], fill=_hsv(rng.uniform(0.25, 0.6), 0.25, 0.95) + (255,))
    for _ in range(rng.randrange(1, 4)):
        cx, cy, r = rng.randrange(120, 392), rng.randrange(110, 300), rng.randrange(40, 80)
        d.line([(cx, cy), (cx + rng.randrange(-30, 30), S)], fill=(50, 140, 60, 255), width=12)
        petal = _hsv(rng.random(), 0.7, 1.0) + (235,)
        n = rng.randrange(5, 10)
        for k in range(n):
            a = 2 * math.pi * k / n
            px, py = cx + r * math.cos(a), cy + r * math.sin(a)
            d.ellipse([px - r * 0.6, py - r * 0.6, px + r * 0.6, py + r * 0.6], fill=petal)
        d.ellipse([cx - r * 0.45, cy - r * 0.45, cx + r * 0.45, cy + r * 0.45], fill=(255, 215, 70, 255))


def _scene_mountain(d, rng, S):
    for y in range(S):
        t = y / S
        d.line([(0, y), (S, y)], fill=(int(150 + 80 * t), int(190 + 50 * t), 255))
    for layer in range(3):
        base = 300 + layer * 60
        tone = 110 - layer * 30
        x = -80
        while x < S:
            w, h = rng.randrange(160, 300), rng.randrange(140, 300) - layer * 40
            peak = (x + w // 2, base - h)
            d.polygon([(x, S), peak, (x + w, S)], fill=(tone, tone + 15, tone + 40, 255))
            if layer == 0:
                d.polygon([peak, (peak[0] - w // 8, peak[1] + h // 4), (peak[0] + w // 8, peak[1] + h // 4)],
                          fill=(250, 250, 255, 255))
            x += rng.randrange(100, 220)
    for _ in range(rng.randrange(6, 16)):
        tx, ty = rng.randrange(S), rng.randrange(430, 500)
        d.polygon([(tx - 14, ty + 30), (tx, ty - 30), (tx + 14, ty + 30)], fill=(30, 90, 50, 255))


SCENES = [_scene_landscape, _scene_circles, _scene_planet, _scene_city, _scene_sea, _scene_pattern,
          _scene_flower, _scene_mountain]


def make_2d(i: int) -> bytes:
    rng = random.Random(500 + i)
    S = 512
    im = Image.new("RGB", (S, S))
    SCENES[i % len(SCENES)](ImageDraw.Draw(im, "RGBA"), rng, S)
    return _png(im.resize((256, 256), Image.LANCZOS))


def make_gif(i: int, frames: int = None) -> bytes:
    """도트 그림 애니메이션. 번호마다 그림·움직임·배경이 다르다(색 수는 적게 유지)."""
    rng = random.Random(900 + i)
    n = frames or rng.choice([4, 6, 8, 10, 12])
    bg = (rng.randrange(20, 90), rng.randrange(20, 90), rng.randrange(40, 120))
    bg2 = tuple(min(255, c + 18) for c in bg)
    sprite = draw_sprite(300 + i, box=44)
    motion, backdrop = i % 5, (i // 5) % 3
    stars = [(rng.randrange(60), rng.randrange(60), rng.randrange(2, 5)) for _ in range(10)]
    images = []
    for k in range(n):
        im = Image.new("RGB", (64, 64), bg)
        d = ImageDraw.Draw(im)
        if backdrop == 1:      # 줄무늬가 아래로 흐름
            for y in range(-16, 64, 16):
                d.rectangle([0, y + (k * 16 // n), 64, y + (k * 16 // n) + 7], fill=bg2)
        elif backdrop == 2:    # 반짝이는 별
            for n_star, (x, y, period) in enumerate(stars):
                if (k + n_star) % period:
                    d.rectangle([x, y, x + 1, y + 1], fill=(255, 255, 200))
        phase = 2 * math.pi * k / n
        cur, x, y = sprite, 10, 10
        if motion == 0:        # 위아래로 통통
            y += round(8 * math.sin(phase))
        elif motion == 1:      # 원을 그리며 이동
            x, y = x + round(8 * math.cos(phase)), y + round(8 * math.sin(phase))
        elif motion == 2:      # 옆으로 지나감
            x = (k * 64 // n + 10) % 64 - 22
            im.paste(cur, (x + 64, y), cur)
        elif motion == 3:      # 90도씩 회전
            cur = sprite.rotate(90 * (k % 4))
        else:                  # 커졌다 작아짐
            size = 28 + round(16 * abs(math.sin(phase / 2)))
            cur = sprite.resize((size, size), Image.NEAREST)
            x = y = (64 - size) // 2
        im.paste(cur, (x, y), cur)
        images.append(im)
    buf = io.BytesIO()
    images[0].save(buf, "GIF", save_all=True, append_images=images[1:],
                   duration=rng.choice([60, 80, 100, 140]), loop=0)
    return buf.getvalue()


# ---------- 탐지 테스트용 변형 (모두 무해) ----------
def _png_with_text(data: bytes, text: str) -> bytes:
    info = PngInfo()
    info.add_text("Comment", text)
    return _png(Image.open(io.BytesIO(data)), pnginfo=info)


def _png_bad_crc(data: bytes) -> bytes:
    """IEND 앞에 CRC가 틀린 보조(tEXt) 청크를 넣는다."""
    body = b"Comment\x00img.panbyeol crc test"
    chunk = struct.pack(">I", len(body)) + b"tEXt" + body + struct.pack(">I", (zlib.crc32(b"tEXt" + body) ^ 1) & 0xFFFFFFFF)
    return data[:-12] + chunk + data[-12:]


PNG_CASES = [
    ("trailing", "파일 끝에 무해한 테스트 문자열 추가", lambda d: (trailing_data_test.append(d, "sample")[0], ".png")),
    ("lsb", "픽셀 LSB에 무해한 테스트 문자열 기록", lambda d: (lsb_test_generator.embed(d, "sample-lsb")[0], ".png")),
    ("extension", "PNG 파일의 확장자만 .jpg로 변경 (형식 위장)", lambda d: (d, ".jpg")),
    ("truncated", "파일 뒷부분이 잘린 손상 이미지", lambda d: (d[: len(d) * 6 // 10], ".png")),
    ("bigmeta", "비정상적으로 큰 메타데이터(약 90KB 텍스트)", lambda d: (_png_with_text(d, "img.panbyeol oversized metadata test " * 2500), ".png")),
    ("scripttext", "메타데이터에 스크립트 모양의 무해한 텍스트", lambda d: (_png_with_text(d, HARMLESS_SCRIPT_TEXT), ".png")),
    ("combo", "LSB 테스트 마커 + 파일 끝 추가 데이터 (독립 근거 2개)", lambda d: (trailing_data_test.append(lsb_test_generator.embed(d, "combo")[0], "combo")[0], ".png")),
    ("badcrc", "CRC가 틀린 청크가 들어 있는 PNG", lambda d: (_png_bad_crc(d), ".png")),
    ("metadata", "평범한 설명 메타데이터 추가 (Impossible 단계에서만 차단)", lambda d: (metadata_mutation.mutate(d, "PNG", "add", "made with img.panbyeol")[0], ".png")),
    ("rgb", "픽셀 몇 개의 색만 살짝 변경 (해시만 달라지는 정상 파일)", lambda d: (rgb_mutation.mutate(d, "PNG", 12, 6, 3)[0], ".png")),
]


def _gif_comment(data: bytes, text: str) -> bytes:
    buf = io.BytesIO()
    Image.open(io.BytesIO(data)).save(buf, "GIF", save_all=True, comment=text.encode("ascii"))
    return buf.getvalue()


GIF_CASES = [
    ("trailing", "파일 끝에 무해한 테스트 문자열 추가", lambda d, i: (trailing_data_test.append(d, "sample")[0], ".gif")),
    ("extension", "GIF 파일의 확장자만 .png로 변경 (형식 위장)", lambda d, i: (d, ".png")),
    ("truncated", "파일 뒷부분이 잘린 손상 GIF", lambda d, i: (d[: len(d) * 6 // 10], ".gif")),
    ("scripttext", "주석에 스크립트 모양의 무해한 텍스트", lambda d, i: (_gif_comment(d, HARMLESS_SCRIPT_TEXT), ".gif")),
    ("manyframes", "프레임이 제한(200)보다 많은 GIF", lambda d, i: (make_gif(i, frames=config.MAX_GIF_FRAMES + 12), ".gif")),
    ("combo", "프레임 순서 뒤집기 + 파일 끝 추가 데이터", lambda d, i: (trailing_data_test.append(gif_mutation.mutate(d, "reverse")[0], "combo")[0], ".gif")),
    ("comment", "평범한 주석 메타데이터 추가 (Impossible 단계에서만 차단)", lambda d, i: (_gif_comment(d, "made with img.panbyeol"), ".gif")),
    ("reverse", "프레임 순서만 뒤집은 정상 GIF", lambda d, i: (gif_mutation.mutate(d, "reverse")[0], ".gif")),
    ("duration", "프레임 지속시간만 바꾼 정상 GIF", lambda d, i: (gif_mutation.mutate(d, "duration", 30)[0], ".gif")),
    ("palette", "팔레트 색 수를 줄인 정상 GIF", lambda d, i: (gif_mutation.mutate(d, "palette", colors=8)[0], ".gif")),
]

GROUPS = [("dot", "2D 도트", make_dot, ".png"), ("image2d", "2D 그림", make_2d, ".png"), ("gif", "GIF", make_gif, ".gif")]


# ---------- 기법별 예시: 기법 9종 × (도트·2D·GIF) × 10장, 모두 무해 ----------
KINDS = [("dot", "2D 도트"), ("image2d", "2D 그림"), ("gif", "GIF")]
PER_KIND = 10
XSS_NAMES = ["<img src=x onerror=alert(1)>", "<svg onload=alert(1)>", "\"><img src=x onerror=alert(2)>",
             "<body onload=alert(1)>", "<iframe src=javascript:alert(1)>"]
XSS_FILENAME = XSS_NAMES[0] + ".png"
COMMAND_TEXTS = ["<?php echo 'img.panbyeol harmless test'; ?>", "powershell -NoProfile (img.panbyeol test text only)",
                 "cmd.exe /c echo img.panbyeol-test (text only)", "/bin/sh -c 'echo img.panbyeol-test' (text only)",
                 "eval('img.panbyeol harmless test')"]


def _save_gif(frames, durations, loop, **kw) -> bytes:
    buf = io.BytesIO()
    frames[0].save(buf, "GIF", save_all=True, append_images=frames[1:], duration=durations,
                   loop=0 if loop is None else loop, **kw)
    return buf.getvalue()


def make_2d_gif(i: int, frames: int = 8) -> bytes:
    """2D 그림을 옆으로 흘려보내는 GIF (색 수를 줄여 픽셀 값이 그대로 보존되게 한다)."""
    from PIL import ImageChops
    im = Image.open(io.BytesIO(make_2d(i))).resize((96, 96), Image.LANCZOS).quantize(48).convert("RGB")
    return _save_gif([ImageChops.offset(im, k * 96 // frames, 0) for k in range(frames)], 90, 0)


def _base(kind: str, n: int) -> bytes:
    return {"dot": make_dot, "image2d": make_2d, "gif": make_gif}[kind](n)


def _anim(kind: str, n: int) -> bytes:
    if kind == "image2d":
        return make_2d_gif(n)
    return make_gif((1000 if kind == "dot" else 0) + n, frames=8)


def _gif_first_frame(data: bytes, edit) -> bytes:
    """GIF 첫 프레임의 RGB 배열만 고쳐서 다시 GIF로 저장한다."""
    import numpy as np
    frames, durations, loop = gif_mutation._load_frames(data)
    frames = [f.convert("RGB") for f in frames]
    frames[0] = Image.fromarray(edit(np.asarray(frames[0]).copy()))
    return _save_gif(frames, durations, loop)


def _rgb_values(arr, payload: bytes):
    import numpy as np
    flat = arr.reshape(-1).copy()
    flat[: len(payload)] = np.frombuffer(payload, dtype=np.uint8)
    return flat.reshape(arr.shape)


def _gif_alpha_mask(data: bytes, text: str) -> bytes:
    """GIF는 투명/불투명 1비트만 지원하므로, 첫 프레임의 투명 여부로 테스트 문자열의 비트를 기록한다."""
    import numpy as np
    bits = np.unpackbits(np.frombuffer((config.ALPHA_TEST_MARKER + text).encode("ascii") + b"\x00", dtype=np.uint8))
    frames, durations, loop = gif_mutation._load_frames(data)
    out = []
    for n, frame in enumerate(frames):
        arr = np.asarray(frame).copy()
        alpha = np.full(arr.shape[0] * arr.shape[1], 255, dtype=np.uint8)
        if n == 0:
            alpha[: bits.size] = bits * 255
        arr[..., 3] = alpha.reshape(arr.shape[:2])
        out.append(Image.fromarray(arr))
    return _save_gif(out, durations, loop, disposal=2)


def _t_lsb(kind, i, text):
    d = _base(kind, i)
    if kind != "gif":
        return lsb_test_generator.embed(d, text)[0], ".png", None
    payload = (config.LSB_TEST_MARKER + text).encode("ascii") + b"\x00"
    return _gif_first_frame(d, lambda a: color_dna_analyzer.embed_lsb_bytes(a, payload)), ".gif", None


def _t_rgb(kind, i, text):
    d = _base(kind, i)
    if kind != "gif":
        return channel_test_generator.embed_rgb_values(d, text)[0], ".png", None
    payload = (config.RGB_TEST_MARKER + text).encode("ascii") + b"\x00"
    return _gif_first_frame(d, lambda a: _rgb_values(a, payload)), ".gif", None


def _t_alpha(kind, i, text):
    d = _base(kind, i)
    if kind != "gif":
        return channel_test_generator.embed_alpha(d, text)[0], ".png", None
    return _gif_alpha_mask(d, text), ".gif", None


def _t_frames(kind, i, text):
    return channel_test_generator.embed_gif_frames(_anim(kind, i), f"g{i % 100:02d}")[0], ".gif", None


def _t_metadata(kind, i, text):
    # GIF에는 PHP 표식을 넣지 않는다: 'GIF + <?php' 조합은 실제 백신 시그니처에 걸리므로 예시로 만들지 않는다.
    texts = COMMAND_TEXTS[1:] if kind == "gif" else COMMAND_TEXTS
    d, command = _base(kind, i), texts[i % len(texts)]
    if kind == "gif":
        return _gif_comment(d, command + " " + "img.panbyeol oversized metadata test " * 2500), ".gif", None
    return _png(Image.open(io.BytesIO(d)), pnginfo=_text_info(
        Comment=command, Padding="img.panbyeol oversized metadata test " * 2500)), ".png", None


def _t_appended(kind, i, text):
    return trailing_data_test.append(_base(kind, i), text)[0], (".gif" if kind == "gif" else ".png"), None


def _t_spoof(kind, i, text):
    fake = ([".png", ".jpg"] if kind == "gif" else [".jpg", ".gif"])[i % 2]
    return _base(kind, i), fake, None


def _t_malformed(kind, i, text):
    d = _base(kind, i)
    if kind == "gif":
        return d[: len(d) * (5 + i % 4) // 10], ".gif", None
    bad = _png_bad_crc(d)
    return (bad if i % 2 else bad[: len(bad) * (5 + i % 4) // 10]), ".png", None


def _t_xss(kind, i, text):
    d, ext = _base(kind, i), (".gif" if kind == "gif" else ".png")
    out = _gif_comment(d, HARMLESS_SCRIPT_TEXT) if kind == "gif" else _png_with_text(d, HARMLESS_SCRIPT_TEXT)
    return out, ext, XSS_NAMES[i % len(XSS_NAMES)] + ext


# (번호, 기법 이름, 파일명 조각, 설명, 만드는 함수, 반드시 나와야 하는 근거)
TECHNIQUES = [
    ("1-1", "LSB Steganography", "lsb", "RGB 최하위 비트(LSB)에 무해한 테스트 문자열을 숨긴 이미지", _t_lsb, "lsb_test_marker"),
    ("1-2", "RGB Data Hiding", "rgb", "픽셀 색상값 자체를 무해한 테스트 문자열의 바이트로 바꾼 이미지 (왼쪽 위 픽셀 몇 개의 색이 달라짐)", _t_rgb, "rgb_test_marker"),
    ("1-3", "Alpha Channel Hiding", "alpha", "투명도(Alpha) 채널에 무해한 테스트 문자열을 숨긴 이미지 (GIF는 투명/불투명 1비트로 기록)", _t_alpha, "alpha_test_marker"),
    ("1-4", "GIF Frame Steganography", "gifframes", "무해한 테스트 문자열을 여러 프레임에 8바이트씩 나누어 숨긴 GIF (프레임이 필요한 기법이라 도트·2D 그림도 GIF로 만듦)", _t_frames, "gif_frame_test_marker"),
    ("2-1", "Metadata Abuse", "metadata", "메타데이터에 명령어 모양의 무해한 문자열과 불필요하게 큰 데이터를 넣은 이미지", _t_metadata, "metadata_suspicious_string"),
    ("2-2", "Appended Data", "appended", "이미지 종료 지점 뒤에 무해한 테스트 문자열을 붙인 이미지", _t_appended, "trailing_data"),
    ("2-3", "File Extension Spoofing", "spoof", "확장자와 실제 형식이 다른 파일 (형식 위장)", _t_spoof, "format_mismatch"),
    ("2-4", "Malformed Image Structure", "malformed", "CRC가 틀린 청크가 있거나 뒷부분이 잘린 손상 이미지", _t_malformed, None),
    ("3-1", "XSS (웹 취약점 점검)", "xss", "파일명과 메타데이터에 HTML·JavaScript 모양의 무해한 문자열을 넣은 이미지. 이미지 은닉 기법이 아니라 웹 취약점 점검용이다", _t_xss, "xss_pattern_in_filename"),
]


def build_technique(number: str, kind: str, i: int):
    """(데이터, 저장 파일명, 제출 파일명 또는 None)"""
    order = [t[0] for t in TECHNIQUES].index(number)
    _, _, slug, _, fn, _ = TECHNIQUES[order]
    # 원본 번호: 0~9 정상 예시, 10~19 탐지 테스트 변형, 20~ 기법별 예시 (서로 겹치지 않는다)
    data, ext, upload_name = fn(kind, 20 + order * PER_KIND + i, f"{slug}-{kind}-{i + 1:02d}")
    return data, f"{number}_{slug}_{kind}_{i + 1:02d}{ext}", upload_name


def _text_info(**items):
    info = PngInfo()
    for key, value in items.items():
        info.add_text(key, value)
    return info


def _observe(data: bytes, name: str) -> dict:
    """실제 파이프라인으로 검사한 결과(현재 설치된 엔진 기준)를 기록한다."""
    result = pipeline.analyze_bytes(data, name, None, "MEDIUM")
    allowed = {}
    for level in config.SECURITY_LEVELS:
        allowed[level] = admission.decide(pipeline.analyze_bytes(data, name, None, level), level)["allowed"]
    return {"verdict": result["display"], "allowed": allowed}


def main() -> int:
    if OUT.exists():
        shutil.rmtree(OUT)
    index = []
    for number, technique, slug, desc, _, expected in TECHNIQUES:
        for kind, kind_title in KINDS:
            (OUT / "techniques" / number / kind).mkdir(parents=True, exist_ok=True)
            for i in range(PER_KIND):
                data, filename, upload_name = build_technique(number, kind, i)
                rel = f"techniques/{number}/{kind}/{filename}"
                (OUT / rel).write_bytes(data)
                seen = pipeline.analyze_bytes(data, upload_name or filename, None, "MEDIUM")
                types = {f["finding_type"] for f in seen["raw_findings"]}
                if (expected and expected not in types) or seen["final_verdict"] not in (
                        ("취약 의심", "비정상", "분석 보류") if number == "2-4" else ("취약 의심", "비정상")):
                    raise SystemExit(f"예시가 의도대로 탐지되지 않음: {rel} → {seen['display']} {sorted(types)}")
                entry = {"file": rel, "group": "gif" if data[:3] == b"GIF" else kind,
                         "group_title": f"{number} {technique}", "kind": "technique", "technique": f"{number} {technique}",
                         "style": kind_title, "description": desc, **_observe(data, upload_name or filename)}
                if upload_name:
                    entry["upload_name"] = upload_name
                index.append(entry)
    for key, title, maker, ext in GROUPS:
        (OUT / "normal" / key).mkdir(parents=True)
        (OUT / "test_cases" / key).mkdir(parents=True)
        for i in range(10):
            data = maker(i)
            rel = f"normal/{key}/{key}_{i + 1:02d}{ext}"
            (OUT / rel).write_bytes(data)
            index.append({"file": rel, "group": key, "group_title": title, "kind": "normal",
                          "description": "정상 예시", **_observe(data, rel.split("/")[-1])})
            data = maker(10 + i)
            if key == "gif":
                case, desc, fn = GIF_CASES[i]
                out, out_ext = fn(data, 10 + i)
            else:
                case, desc, fn = PNG_CASES[i]
                out, out_ext = fn(data)
            rel = f"test_cases/{key}/{key}_{i + 1:02d}_{case}{out_ext}"
            (OUT / rel).write_bytes(out)
            index.append({"file": rel, "group": key, "group_title": title, "kind": "test_case",
                          "description": desc, **_observe(out, rel.split("/")[-1])})

    (OUT / "engine_test").mkdir()
    eicar = ("X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*").encode("ascii")
    (OUT / "engine_test" / "eicar_test.txt").write_bytes(eicar)
    index.append({"file": "engine_test/eicar_test.txt", "group": "engine", "group_title": "백신 연동 확인",
                  "kind": "engine_test",
                  "description": "EICAR 표준 테스트 파일. 실제 악성코드가 아니며 모든 백신이 '탐지'로 반응하도록 약속된 무해한 텍스트다. "
                                 "이미지가 아닌 별도 파일로만 사용한다.", **_observe(eicar, "eicar_test.txt")})

    (OUT / "index.json").write_text(json.dumps(index, ensure_ascii=False, indent=2), encoding="utf-8")
    lines = ["# img.panbyeol 예시 이미지", "",
             "`python -m tools.make_samples` 로 생성했다. 모든 그림은 스크립트가 직접 그린 것이다.",
             "**탐지 테스트용 예시는 실제 악성코드가 아니다.** 무해한 테스트 문자열·메타데이터·구조 변형만 들어 있다.",
             "아래 판정은 생성 시점에 이 서버의 엔진으로 실제 검사한 결과(MEDIUM 단계)이며, O/X는 단계별 업로드 허용 여부다.", "",
             "| 파일 | 설명 | 판정 | Low | Medium | High | Impossible |", "|---|---|---|---|---|---|---|"]
    for e in index:
        marks = " | ".join("O" if e["allowed"][lv] else "X" for lv in config.SECURITY_LEVELS)
        lines.append(f"| `{e['file']}` | {e['description']} | {e['verdict']} | {marks} |")
    (OUT / "README.md").write_text("\n".join(lines) + "\n", encoding="utf-8")

    with zipfile.ZipFile(OUT / "img_panbyeol_samples.zip", "w", zipfile.ZIP_DEFLATED) as zf:
        for e in index:
            if e["kind"] != "engine_test":      # EICAR는 내려받는 PC의 백신이 바로 격리하므로 묶음에서 제외
                zf.write(OUT / e["file"], e["file"])
        zf.write(OUT / "README.md", "README.md")
    print(f"{len(index)}개 파일 생성: {OUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
