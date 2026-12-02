"""데이터셋 라이선스 매니페스트 검증 [1-18, 2-17, 3장].

실행: python -m data_governance.manifest_validator
규칙을 하나라도 어긴 행은 승인되지 않으며 학습·공개 저장소 반영 대상에서 제외된다.
매니페스트의 SHA-256이 실제 파일과 다르면 승인 상태를 해제하고 재검증을 요구한다.
목표 수량에 못 미치면 실제 수량과 부족 수량을 보고한다(미확인 이미지로 채우지 않는다).
"""
import csv
import hashlib
from dataclasses import dataclass, field
from pathlib import Path

import config
from data_governance import label_manager, license_policy

LICENSE_COLUMNS = ["asset_id", "filename", "asset_title", "creator", "source_url", "license_id",
                   "license_url", "download_date", "sha256", "modifications",
                   "ml_training_permission", "redistribution_permission", "repo_upload_allowed",
                   "verified_at"]


@dataclass
class RowResult:
    asset_id: str
    row: dict
    errors: list = field(default_factory=list)
    needs_reverification: bool = False

    @property
    def approved(self) -> bool:
        return not self.errors

    @property
    def trainable(self) -> bool:
        return self.approved and license_policy.can_train(self.row)

    @property
    def repo_uploadable(self) -> bool:
        return self.approved and license_policy.can_upload_to_repo(self.row)


def read_manifest(path) -> list:
    path = Path(path)
    if not path.is_file():
        return []
    with open(path, newline="", encoding="utf-8-sig") as fh:
        reader = csv.DictReader(fh)
        missing = [c for c in LICENSE_COLUMNS if c not in (reader.fieldnames or [])]
        if missing:
            raise ValueError(f"DATASET_LICENSES.csv 필수 열 누락: {missing}")
        return [{k: (v or "").strip() for k, v in r.items() if k} for r in reader
                if (r.get("asset_id") or "").strip()]


def _file_for(dataset_dir: Path, filename: str):
    """매니페스트의 filename(dataset/ 기준 상대 경로)을 dataset 폴더 안의 실제 파일로 바꾼다."""
    base = dataset_dir.resolve()
    target = (base / filename).resolve()
    if base not in target.parents:
        return None
    return target


def validate_row(row: dict, dataset_dir: Path, notices_text: str = "") -> RowResult:
    result = RowResult(asset_id=row.get("asset_id", ""), row=row)
    err = result.errors.append
    lic = license_policy.normalize_license(row.get("license_id"))
    own_work = lic == license_policy.normalize_license(config.OWN_WORK_LICENSE_ID)

    ok, reason = license_policy.license_decision(row.get("license_id"))
    if not ok:
        err(f"라이선스 제외: {reason}")
    for column in ("ml_training_permission", "redistribution_permission"):
        if row.get(column, "").upper() not in license_policy.PERMISSION_VALUES:
            err(f"{column} 값은 ALLOWED/DENIED/UNKNOWN 중 하나여야 함")
    required = ["filename", "creator", "download_date", "sha256", "verified_at"]
    if not own_work:
        required += ["asset_title", "source_url", "license_url"]
    for column in required:
        if not row.get(column):
            err(f"필수 항목 누락: {column}")
    if not own_work and row.get("source_url"):
        if license_policy.is_site_only_url(row["source_url"]):
            err("source_url이 사이트 주소뿐임: 개별 파일·작품 페이지 URL을 기록해야 함")
        elif license_policy.needs_per_file_check(row["source_url"]) and not row.get("license_url"):
            err("OpenGameArt·Wikimedia Commons 자료는 파일별 라이선스 확인 기록이 필요함")
    if lic in license_policy.ATTRIBUTION_LICENSES:
        if row.get("modifications", "") == "":
            err("CC BY 자료는 변경 여부(modifications)를 기록해야 함")
        if license_policy.can_redistribute(row) and (
                row.get("source_url", "") not in notices_text or row.get("asset_title", "") not in notices_text
                or row.get("creator", "") not in notices_text):
            err("CC BY 자료의 저작자·작품명·원본 URL이 THIRD_PARTY_NOTICES.md에 기록되지 않음")

    allowed_flag = row.get("repo_upload_allowed", "").lower()
    if allowed_flag not in ("true", "false"):
        err("repo_upload_allowed 값은 true/false 여야 함")
    elif allowed_flag == "true" and not license_policy.can_upload_to_repo(row):
        err("repo_upload_allowed=true 인데 학습·재배포 권한이 모두 ALLOWED가 아님")

    if row.get("filename"):
        path = _file_for(dataset_dir, row["filename"])
        if path is None:
            err("filename이 dataset 폴더를 벗어남")
        elif not path.is_file():
            err("파일이 dataset 폴더에 없음")
        elif row.get("sha256") and hashlib.sha256(path.read_bytes()).hexdigest() != row["sha256"].lower():
            result.needs_reverification = True
            err("SHA-256 불일치: 승인 상태 해제, 재검증 필요")
    return result


def validate_manifest(manifest_path=None, dataset_dir=None, notices_path=None) -> list:
    dataset_dir = Path(dataset_dir or config.resolve_path(config.DATASET_DIR))
    manifest_path = Path(manifest_path or dataset_dir / "manifests" / "DATASET_LICENSES.csv")
    notices_path = Path(notices_path or dataset_dir / "manifests" / "THIRD_PARTY_NOTICES.md")
    notices = notices_path.read_text(encoding="utf-8") if notices_path.is_file() else ""
    results, seen = [], set()
    for row in read_manifest(manifest_path):
        result = validate_row(row, dataset_dir, notices)
        if result.asset_id in seen:
            result.errors.append("asset_id 중복")
        seen.add(result.asset_id)
        results.append(result)
    return results


def trainable_assets(results) -> dict:
    """학습에 쓸 수 있는 자산 {asset_id: row}. 승인되고 ml_training_permission == ALLOWED 인 것만."""
    return {r.asset_id: r.row for r in results if r.trainable}


def quantity_report(results, labels: list) -> dict:
    """클래스별 권리 확인 수량과 목표 대비 부족 수량 [1-2-10, 1-18-14]."""
    label_of = {row["asset_id"]: row["class_label"] for row in labels}
    usable = [r for r in results if r.trainable]
    counts = {"normal_dot": 0, "normal_2d": 0}
    for r in usable:
        label = label_of.get(r.asset_id)
        if label in counts:
            counts[label] += 1
    targets = {"normal_dot": config.TARGET_DOT_DATASET, "normal_2d": config.TARGET_IMAGE2D_DATASET}
    return {label: {"verified": counts[label], "target": targets[label],
                    "shortage": max(0, targets[label] - counts[label])} for label in counts}


def main() -> int:
    dataset_dir = config.resolve_path(config.DATASET_DIR)
    results = validate_manifest()
    labels = label_manager.read_labels(dataset_dir / "manifests" / "DATASET_LABELS.csv")
    rejected = [r for r in results if not r.approved]
    print(f"매니페스트 행: {len(results)}개, 승인: {len(results) - len(rejected)}개, 제외: {len(rejected)}개")
    for r in rejected:
        print(f"  [제외] {r.asset_id}: " + "; ".join(r.errors))
    for label, q in quantity_report(results, labels).items():
        print(f"{label}: 권리 확인 {q['verified']}개 / 목표 {q['target']}개 (부족 {q['shortage']}개)")
    print("라이선스 미확인 이미지로 목표 수량을 채우지 않는다.")
    return 1 if rejected else 0


if __name__ == "__main__":
    raise SystemExit(main())
