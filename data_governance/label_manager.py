"""데이터 정답 라벨 관리 [1-14-13, 1-17, 2-16]."""
import csv
from pathlib import Path

ALLOWED_CLASS_LABELS = {"normal_dot", "normal_2d", "benign_mutation", "gif_reference"}
# 검증된 별도 정답 데이터가 없으므로 기본 데이터셋에 만들지 않는 라벨
FORBIDDEN_CLASS_LABELS = {"malicious_image", "malware", "malicious"}
LABEL_COLUMNS = ["asset_id", "class_label", "group_id", "split", "label_source", "reviewer", "created_at"]
SPLIT_NAMES = {"train", "validation", "test"}


class LabelError(ValueError):
    pass


def validate_label(class_label: str) -> str:
    if class_label in FORBIDDEN_CLASS_LABELS:
        raise LabelError(f"'{class_label}' 라벨은 검증된 정답 데이터 없이 임의로 만들 수 없습니다.")
    if class_label not in ALLOWED_CLASS_LABELS:
        raise LabelError(f"허용되지 않는 라벨: {class_label!r}. 허용: {sorted(ALLOWED_CLASS_LABELS)}")
    return class_label


def relabel(current_label: str, new_label: str) -> str:
    """라벨 변경 검증. 무해한 변형(benign_mutation)은 다른 라벨로 바꿀 수 없다."""
    validate_label(new_label)
    if current_label == "benign_mutation" and new_label != "benign_mutation":
        raise LabelError("Mutation Lab 샘플은 benign_mutation 라벨을 유지해야 합니다.")
    return new_label


def read_labels(path) -> list:
    path = Path(path)
    if not path.is_file():
        return []
    with open(path, newline="", encoding="utf-8-sig") as fh:
        reader = csv.DictReader(fh)
        missing = [c for c in LABEL_COLUMNS if c not in (reader.fieldnames or [])]
        if missing:
            raise LabelError(f"DATASET_LABELS.csv 필수 열 누락: {missing}")
        rows = [dict(r) for r in reader if (r.get("asset_id") or "").strip()]
    for row in rows:
        validate_label(row["class_label"])
        if row["split"] and row["split"] not in SPLIT_NAMES:
            raise LabelError(f"허용되지 않는 split: {row['split']!r} (asset {row['asset_id']})")
    return rows


def write_labels(path, rows: list) -> None:
    for row in rows:
        validate_label(row["class_label"])
    with open(path, "w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=LABEL_COLUMNS, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)
