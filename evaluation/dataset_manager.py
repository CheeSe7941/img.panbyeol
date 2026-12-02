"""평가용 데이터 관리 [1-2-8, 1-8-11, 1-8-12].

정상 기준, 무해한 변형, GIF 참고, 백신 연동 테스트 데이터를 서로 섞지 않고 따로 돌려준다.
"""
from dataclasses import dataclass
from pathlib import Path

import config
from data_governance import dataset_splitter, label_manager

NORMAL_LABELS = ("normal_dot", "normal_2d")


@dataclass(frozen=True)
class LabeledSample:
    """정답 라벨이 고정된 평가 샘플."""
    name: str
    label: str
    data: bytes
    group_id: str = ""


def load_split(split: str = "test", dataset_dir=None) -> dict:
    """{'normal': [...], 'benign_mutation': [...], 'gif_reference': [...]} — split에 속한 샘플만."""
    from data_governance import manifest_validator
    dataset_dir = Path(dataset_dir or config.resolve_path(config.DATASET_DIR))
    labels = label_manager.read_labels(dataset_dir / "manifests" / "DATASET_LABELS.csv")
    leaks = dataset_splitter.find_group_leaks([(r["asset_id"], r["group_id"], r["split"]) for r in labels])
    if leaks:
        raise ValueError(f"같은 그룹이 여러 split에 포함됨(데이터 누수): {leaks}")
    files = {r.asset_id: r.row["filename"] for r in manifest_validator.validate_manifest(dataset_dir=dataset_dir)
             if r.approved}
    out = {"normal": [], "benign_mutation": [], "gif_reference": []}
    for row in labels:
        if row["split"] != split or row["asset_id"] not in files:
            continue
        path = dataset_dir / files[row["asset_id"]]
        key = "normal" if row["class_label"] in NORMAL_LABELS else row["class_label"]
        out[key].append(LabeledSample(path.name, row["class_label"], path.read_bytes(), row["group_id"]))
    return out
