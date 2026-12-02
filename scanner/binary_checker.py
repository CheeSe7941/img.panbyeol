"""파일 구조 파싱과 종료부 추가 데이터 검사 [1-4-1, 1-4-2, 1-4-8, 2-6].

표준 라이브러리만으로 PNG 청크, JPEG 세그먼트, GIF 블록을 따라가 이미지 종료 지점을 찾는다.
픽셀을 디코딩하지 않으므로 GIF 프레임 수를 디코딩 전에 확인하는 데에도 쓴다.
"""
import struct
import zlib
from dataclasses import dataclass, field

import config
from scanner.findings import make_finding

PNG_SIG = b"\x89PNG\r\n\x1a\n"


@dataclass
class StructureInfo:
    fmt: str
    end_offset: int = None          # 이미지 데이터가 끝나는 오프셋(다음 바이트 위치)
    errors: list = field(default_factory=list)
    chunks: list = field(default_factory=list)       # PNG 청크 / JPEG 마커 요약
    gif_frames: list = field(default_factory=list)   # GIF 프레임 구조 정보
    gif_canvas: tuple = None
    gif_global_palette: int = 0
    gif_loop: int = None            # NETSCAPE 반복 횟수 (없으면 None)


def _parse_png(data: bytes, info: StructureInfo) -> None:
    pos = len(PNG_SIG)
    while True:
        if pos + 12 > len(data):
            info.errors.append({"code": "truncated", "offset": pos, "detail": "IEND 청크 전에 파일이 끝남"})
            return
        length, ctype = struct.unpack(">I4s", data[pos:pos + 8])
        end = pos + 12 + length
        if end > len(data):
            info.errors.append({"code": "truncated", "offset": pos, "detail": "청크 길이가 파일 크기를 넘음"})
            return
        crc = struct.unpack(">I", data[end - 4:end])[0]
        if zlib.crc32(data[pos + 4:end - 4]) & 0xFFFFFFFF != crc:
            info.errors.append({"code": "crc_mismatch", "offset": pos,
                                "detail": f"{ctype.decode('latin-1')} 청크 CRC 불일치"})
        info.chunks.append({"type": ctype.decode("latin-1"), "offset": pos, "length": length})
        pos = end
        if ctype == b"IEND":
            info.end_offset = pos
            return


def _parse_jpeg(data: bytes, info: StructureInfo) -> None:
    pos, n = 2, len(data)
    while True:
        if pos + 2 > n:
            info.errors.append({"code": "truncated", "offset": pos, "detail": "EOI 마커 전에 파일이 끝남"})
            return
        if data[pos] != 0xFF:
            info.errors.append({"code": "bad_marker", "offset": pos, "detail": "마커 위치에 0xFF가 없음"})
            return
        while pos + 1 < n and data[pos + 1] == 0xFF:  # 채움 바이트
            pos += 1
        if pos + 2 > n:
            info.errors.append({"code": "truncated", "offset": pos, "detail": "EOI 마커 전에 파일이 끝남"})
            return
        marker = data[pos + 1]
        if marker == 0xD9:
            info.end_offset = pos + 2
            return
        if marker == 0x01 or 0xD0 <= marker <= 0xD7:
            pos += 2
            continue
        if pos + 4 > n:
            info.errors.append({"code": "truncated", "offset": pos, "detail": "세그먼트 길이를 읽을 수 없음"})
            return
        seg_len = struct.unpack(">H", data[pos + 2:pos + 4])[0]
        if seg_len < 2 or pos + 2 + seg_len > n:
            info.errors.append({"code": "truncated", "offset": pos, "detail": "세그먼트 길이가 잘못됨"})
            return
        info.chunks.append({"type": f"FF{marker:02X}", "offset": pos, "length": seg_len})
        pos += 2 + seg_len
        if marker == 0xDA:  # SOS 뒤의 엔트로피 데이터에서 다음 실제 마커를 찾는다
            while True:
                i = data.find(b"\xff", pos)
                if i < 0 or i + 1 >= n:
                    info.errors.append({"code": "truncated", "offset": pos, "detail": "EOI 마커 전에 파일이 끝남"})
                    return
                nxt = data[i + 1]
                if nxt == 0x00 or 0xD0 <= nxt <= 0xD7 or nxt == 0xFF:
                    pos = i + 1 if nxt == 0xFF else i + 2
                    continue
                pos = i
                break


def _skip_sub_blocks(data: bytes, pos: int) -> int:
    """GIF 서브블록을 건너뛴다. 범위를 벗어나면 IndexError."""
    while True:
        size = data[pos]
        pos += 1
        if size == 0:
            return pos
        pos += size
        if pos > len(data):
            raise IndexError


def _parse_gif(data: bytes, info: StructureInfo) -> None:
    pos = 0
    try:
        width, height, packed = struct.unpack("<HHB", data[6:11])
        info.gif_canvas = (width, height)
        pos = 13
        if packed & 0x80:
            info.gif_global_palette = 2 ** ((packed & 7) + 1)
            pos += 3 * info.gif_global_palette
        pending = {"delay_cs": None, "disposal": None, "transparent": False}
        while True:
            block = data[pos]
            if block == 0x3B:
                info.end_offset = pos + 1
                return
            if block == 0x21:
                label = data[pos + 1]
                if label == 0xF9 and data[pos + 2] == 4:
                    gpacked, delay = struct.unpack("<BH", data[pos + 3:pos + 6])
                    pending = {"delay_cs": delay, "disposal": (gpacked >> 2) & 7,
                               "transparent": bool(gpacked & 1)}
                elif label == 0xFF and data[pos + 3:pos + 14] == b"NETSCAPE2.0" and data[pos + 14] == 3:
                    info.gif_loop = struct.unpack("<H", data[pos + 16:pos + 18])[0]
                pos = _skip_sub_blocks(data, pos + 2)
            elif block == 0x2C:
                x, y, w, h, ipacked = struct.unpack("<HHHHB", data[pos + 1:pos + 10])
                local = 2 ** ((ipacked & 7) + 1) if ipacked & 0x80 else 0
                frame = {"offset": pos, "x": x, "y": y, "width": w, "height": h,
                         "local_palette": local, **pending}
                pos += 10 + 3 * local
                pos = _skip_sub_blocks(data, pos + 1)  # LZW 최소 코드 크기 1바이트 뒤 서브블록
                info.gif_frames.append(frame)
                pending = {"delay_cs": None, "disposal": None, "transparent": False}
            else:
                info.errors.append({"code": "bad_block", "offset": pos, "detail": f"알 수 없는 블록 0x{block:02X}"})
                return
    except (IndexError, struct.error):
        info.errors.append({"code": "truncated", "offset": min(pos, len(data)),
                            "detail": "GIF 종료 표식(0x3B) 전에 파일이 끝남"})


def parse_structure(data: bytes, fmt: str) -> StructureInfo:
    info = StructureInfo(fmt=fmt)
    if fmt == "PNG" and data.startswith(PNG_SIG):
        _parse_png(data, info)
    elif fmt == "JPEG" and data.startswith(b"\xff\xd8"):
        _parse_jpeg(data, info)
    elif fmt == "GIF" and data[:6] in (b"GIF87a", b"GIF89a"):
        _parse_gif(data, info)
    else:
        info.errors.append({"code": "bad_signature", "offset": 0, "detail": "형식 시그니처가 없음"})
    return info


def _preview(blob: bytes, limit: int = 64) -> dict:
    head = blob[:limit]
    return {"hex": head.hex(), "ascii": "".join(chr(b) if 32 <= b < 127 else "." for b in head)}


def inspect(data: bytes, fmt: str):
    """구조 정보와 finding 목록을 돌려준다. 추가 데이터의 위치와 길이를 근거로 기록한다."""
    info = parse_structure(data, fmt)
    findings = []
    for err in info.errors:
        findings.append(make_finding(
            "structure_anomaly", location=f"offset {err['offset']}", evidence=err, detail=err["detail"]))
    if info.end_offset is not None and info.end_offset < len(data):
        trailing = data[info.end_offset:]
        marker = config.TRAILING_TEST_MARKER.encode("ascii")
        evidence = {"offset": info.end_offset, "length": len(trailing), "preview": _preview(trailing),
                    "known_test_marker": trailing.startswith(marker)}
        detail = f"오프셋 {info.end_offset}부터 {len(trailing)}바이트"
        if evidence["known_test_marker"]:
            detail += ", 알려진 무해한 테스트 마커로 시작함"
        findings.append(make_finding(
            "trailing_data", location=f"offset {info.end_offset}", evidence=evidence, detail=detail))
    return info, findings
