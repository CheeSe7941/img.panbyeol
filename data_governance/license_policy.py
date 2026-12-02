"""이미지 라이선스 정책 [1-18, 2-17]. 표준 라이브러리만 사용한다.

이 규칙은 프로젝트의 데이터 수집 기준이지 법률 자문이 아니다.
"""
from urllib.parse import urlparse

import config

PERMISSION_VALUES = {"ALLOWED", "DENIED", "UNKNOWN"}
SHARE_ALIKE_LICENSES = {"CC-BY-SA-4.0", "CC-BY-SA-3.0"}
ATTRIBUTION_LICENSES = {"CC-BY-4.0"} | SHARE_ALIKE_LICENSES
# 사이트 단위 허용으로 처리하지 않고 파일별 페이지를 반드시 확인해야 하는 출처 [1-18-6]
PER_FILE_CHECK_HOSTS = ("opengameart.org", "commons.wikimedia.org", "wikimedia.org")


def normalize_license(license_id) -> str:
    return str(license_id or "").strip().upper().replace(" ", "-").replace("_", "-")


def license_decision(license_id, admin_approved_sa: bool = False):
    """(허용 여부, 이유)."""
    lic = normalize_license(license_id)
    if not lic or lic == "UNKNOWN":
        return False, "라이선스가 기록되지 않았거나 불명확함"
    if lic in {normalize_license(x) for x in config.ALLOWED_DATASET_LICENSES}:
        return True, "기본 허용 라이선스"
    if lic == normalize_license(config.OWN_WORK_LICENSE_ID):
        return True, "사용자 직접 제작물(제작자·제작일·공개 동의 기록 필요)"
    if lic in SHARE_ALIKE_LICENSES:
        if config.ALLOW_CC_BY_SA_AFTER_REVIEW and admin_approved_sa:
            return True, "CC BY-SA: 동일조건 적용 확인 및 관리자 승인됨"
        return False, "CC BY-SA는 동일조건 확인과 관리자 승인이 있어야 사용할 수 있음"
    if "-NC" in lic or "-ND" in lic:
        return False, "NC·ND 라이선스는 변형·공개 배포 조건과 충돌하므로 제외"
    return False, f"허용 목록에 없는 라이선스: {lic}"


def is_site_only_url(url) -> bool:
    """사이트 주소만 있고 개별 파일·작품 페이지가 아닌 URL인지."""
    parsed = urlparse(str(url or "").strip())
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return True
    return parsed.path.strip("/") == "" and not parsed.query


def needs_per_file_check(url) -> bool:
    host = urlparse(str(url or "")).netloc.lower()
    return any(host == h or host.endswith("." + h) for h in PER_FILE_CHECK_HOSTS)


def can_train(row: dict) -> bool:
    """ml_training_permission == ALLOWED 인 파일만 학습에 쓴다."""
    return str(row.get("ml_training_permission", "")).strip().upper() == "ALLOWED"


def can_redistribute(row: dict) -> bool:
    """redistribution_permission == ALLOWED 인 파일만 공개 저장소에 포함한다."""
    return str(row.get("redistribution_permission", "")).strip().upper() == "ALLOWED"


def can_upload_to_repo(row: dict) -> bool:
    """학습 권리와 공개 재배포 권리가 모두 확인된 경우에만 True."""
    return can_train(row) and can_redistribute(row)
