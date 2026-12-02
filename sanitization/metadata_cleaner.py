"""메타데이터 정리 정책 [1-10-4]."""

POLICIES = {
    "strip_all": "모든 메타데이터를 제거한다. 색상 프로파일·해상도·EXIF(촬영 정보, 방향 등)가 사라질 수 있다.",
    "allowlist": "색상 프로파일(ICC)과 해상도(DPI)만 보존하고 나머지를 제거한다.",
}
DEFAULT_POLICY = "strip_all"


def validate_policy(policy) -> str:
    policy = policy or DEFAULT_POLICY
    if policy not in POLICIES:
        raise ValueError(f"허용되지 않는 정리 정책: {policy!r}. 허용: {sorted(POLICIES)}")
    return policy


def removed_metadata(before: dict, after: dict) -> dict:
    """재생성 전후 Metadata DNA 요약을 비교해 제거된 항목을 돌려준다."""
    before, after = before or {}, after or {}
    keys_b = set(before.get("info_keys", [])) | set(before.get("text") or {})
    keys_a = set(after.get("info_keys", [])) | set(after.get("text") or {})
    return {
        "removed_keys": sorted(keys_b - keys_a),
        "exif_bytes_removed": max(0, before.get("exif_bytes", 0) - after.get("exif_bytes", 0)),
        "icc_profile_removed": bool(before.get("icc_profile_bytes")) and not after.get("icc_profile_bytes"),
        "bytes_before": before.get("total_metadata_bytes", 0),
        "bytes_after": after.get("total_metadata_bytes", 0),
        "notice": "개인정보·색상 프로파일 등 필요한 정보가 함께 사라졌을 수 있다.",
    }
