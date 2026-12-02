"""학습 데이터 적재 [2-16, 2-17]: 매니페스트로 권리와 라벨이 확인된 파일만 읽는다."""
from pathlib import Path

import config
from data_governance import dataset_splitter, label_manager, manifest_validator


class TrainingDataError(RuntimeError):
    pass


def load(dataset_dir=None) -> dict:
    """{'samples': {split: [(asset_id, class_label, path)]}, 'excluded': [...], 'quantity': {...}}.

    - ml_training_permission != ALLOWED 이거나 매니페스트 검증에 실패한 자산은 제외한다.
    - 같은 group_id가 여러 split에 걸쳐 있으면 데이터 누수이므로 중단한다.
    """
    dataset_dir = Path(dataset_dir or config.resolve_path(config.DATASET_DIR))
    results = manifest_validator.validate_manifest(dataset_dir=dataset_dir)
    labels = label_manager.read_labels(dataset_dir / "manifests" / "DATASET_LABELS.csv")
    trainable = manifest_validator.trainable_assets(results)
    leaks = dataset_splitter.find_group_leaks([(r["asset_id"], r["group_id"], r["split"]) for r in labels])
    if leaks:
        raise TrainingDataError(f"같은 그룹이 여러 split에 포함됨(데이터 누수): {leaks}")
    samples = {"train": [], "validation": [], "test": []}
    excluded = [{"asset_id": r.asset_id, "errors": r.errors} for r in results if not r.trainable]
    for row in labels:
        asset = trainable.get(row["asset_id"])
        if asset is None or not row["split"]:
            continue
        samples[row["split"]].append((row["asset_id"], row["class_label"], dataset_dir / asset["filename"]))
    return {"samples": samples, "excluded": excluded,
            "quantity": manifest_validator.quantity_report(results, labels)}


def features_for(samples, wanted_labels) -> tuple:
    """(X, y, asset_ids) — wanted_labels에 속한 샘플만."""
    from ml import feature_extractor
    X, y, ids = [], [], []
    for asset_id, label, path in samples:
        if label in wanted_labels:
            X.append(feature_extractor.extract(path))
            y.append(label)
            ids.append(asset_id)
    return X, y, ids
