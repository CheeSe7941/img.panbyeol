"""Binary DNA [1-3-1]: 원본 파일 바이트 전체의 SHA-256.

값이 다르면 파일 바이트가 다르다는 뜻일 뿐 악성 증거가 아니다.
"""
import hashlib


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def compute(data: bytes) -> dict:
    return {"sha256": sha256_hex(data), "size_bytes": len(data)}
