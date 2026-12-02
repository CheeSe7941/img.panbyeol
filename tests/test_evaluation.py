"""함정 테스트 2, 18, 19, 33~41: 평가 지표, 분할, 라벨, 라이선스."""
import hashlib

import pytest

import config
from data_governance import dataset_splitter, label_manager, license_policy, manifest_validator
from evaluation import confusion_matrix, evaluation_runner, metrics
from evaluation.dataset_manager import LabeledSample
from tests.conftest import make_png


def test_dataset_targets():
    assert config.TARGET_DOT_DATASET == 500 and config.TARGET_IMAGE2D_DATASET == 500
    assert config.TARGET_NORMAL_DATASET == config.TARGET_DOT_DATASET + config.TARGET_IMAGE2D_DATASET
    assert "gif_reference" in label_manager.ALLOWED_CLASS_LABELS       # GIF는 별도 라벨


def test_metrics_with_zero_denominator_are_not_computable():
    m = metrics.compute(TP=0, TN=5, FP=0, FN=0)
    assert m["precision"] is None and m["recall"] is None and m["f1"] is None
    assert metrics.display(m["precision"]) == "계산 불가"
    assert m["accuracy"] == 1.0 and m["fpr"] == 0.0
    m = metrics.compute(TP=3, TN=4, FP=1, FN=2)
    assert m["precision"] == 0.75 and m["recall"] == 0.6 and m["accuracy"] == 0.7 and m["fpr"] == 0.2
    assert abs(m["f1"] - 2 * 0.75 * 0.6 / 1.35) < 1e-12
    assert metrics.compute(0, 0, 0, 0)["accuracy"] is None


def test_confusion_matrix_requires_fixed_labels():
    cm = confusion_matrix.build(["p", "p", "n", "n"], ["p", "n", "p", "n"], positive_label="p")
    assert cm == {"TP": 1, "FN": 1, "FP": 1, "TN": 1}
    with pytest.raises(ValueError):
        confusion_matrix.build(["p", None], ["p", "n"], "p")
    with pytest.raises(ValueError):
        confusion_matrix.build(["p"], [], "p")


def test_split_targets_700_150_150():
    items = [(f"dot{i}", "normal_dot", f"g-dot{i}") for i in range(500)]
    items += [(f"img{i}", "normal_2d", f"g-img{i}") for i in range(500)]
    report = dataset_splitter.split_report(items, dataset_splitter.split_groups(items))
    for label in ("normal_dot", "normal_2d"):
        assert report[label]["actual"] == {"train": 350, "validation": 75, "test": 75}
    assert dataset_splitter.target_counts(1000) == {"train": 700, "validation": 150, "test": 150}


def test_groups_never_cross_splits_even_if_ratios_shift():
    items = []
    for pack in range(12):                    # 에셋 팩 12개, 각 25장
        items += [(f"p{pack}_{i}", "normal_2d", f"pack{pack}") for i in range(25)]
    items += [("base", "normal_dot", "g1"), ("base__rgb", "benign_mutation", "g1"),
              ("base__lsb", "benign_mutation", "g1")]
    assignment = dataset_splitter.split_groups(items)
    rows = [(a, g, assignment[a]) for a, _, g in items]
    assert dataset_splitter.find_group_leaks(rows) == {}
    assert assignment["base"] == assignment["base__rgb"] == assignment["base__lsb"]
    assert dataset_splitter.split_groups(items) == assignment          # 시드 고정 → 재현 가능
    leaked = rows + [("base__x", "g1", "test" if assignment["base"] != "test" else "train")]
    assert "g1" in dataset_splitter.find_group_leaks(leaked)


def test_labels_benign_mutation_never_becomes_malicious():
    with pytest.raises(label_manager.LabelError):
        label_manager.validate_label("malicious_image")
    with pytest.raises(label_manager.LabelError):
        label_manager.relabel("benign_mutation", "malicious_image")
    with pytest.raises(label_manager.LabelError):
        label_manager.relabel("benign_mutation", "normal_dot")
    assert label_manager.relabel("benign_mutation", "benign_mutation") == "benign_mutation"
    assert config.ENABLE_MALWARE_ML_CLASSIFIER is False


def test_model_card_refuses_malware_claims(tmp_path):
    from ml import model_card
    with pytest.raises(ValueError):
        model_card.write("malware_classifier", "x", [], {}, {}, out_dir=tmp_path)
    path = model_card.write("dot_2d_classifier", "도트/2D 분류", ["normal_dot", "normal_2d"], {}, {},
                            out_dir=tmp_path)
    assert "악성코드 탐지 모델이 아니다" in path.read_text(encoding="utf-8")


def test_mutation_detection_evaluation_is_separate_from_malware(engines):
    from mutation_lab import trailing_data_test
    normal = make_png()
    mutated, _ = trailing_data_test.append(normal, "eval")
    samples = [LabeledSample("n1.png", "normal_dot", normal, "g1"),
               LabeledSample("n2.png", "normal_2d", make_png(48, 48), "g2"),
               LabeledSample("m1.png", "benign_mutation", mutated, "g1")]
    outcome = evaluation_runner.run_mutation_detection(samples, None, engines)
    assert outcome["confusion_matrix"] == {"TP": 1, "TN": 2, "FP": 0, "FN": 0}
    assert outcome["task"] == "benign_mutation_detection" and "악성코드 탐지 성능" in outcome["note"]
    assert all("scan_time_ms" in row and "size_bytes" in row for row in outcome["per_file"])
    only_normal = evaluation_runner.run_mutation_detection(samples[:2], None, engines)
    assert only_normal["metrics_display"]["recall"] == "계산 불가"


# ---- 라이선스 정책 [1-18, 2-17] ----

def _row(tmp_path, **overrides):
    data = make_png()
    (tmp_path / "image2d" / "train").mkdir(parents=True, exist_ok=True)
    (tmp_path / "image2d" / "train" / "tree.png").write_bytes(data)
    row = {"asset_id": "a1", "filename": "image2d/train/tree.png", "asset_title": "Tree", "creator": "Kenney",
           "source_url": "https://kenney.nl/assets/nature-kit", "license_id": "CC0-1.0",
           "license_url": "https://creativecommons.org/publicdomain/zero/1.0/", "download_date": "2026-12-01",
           "sha256": hashlib.sha256(data).hexdigest(), "modifications": "none",
           "ml_training_permission": "ALLOWED", "redistribution_permission": "ALLOWED",
           "repo_upload_allowed": "true", "verified_at": "2026-12-01T10:00:00+09:00"}
    row.update(overrides)
    return row


def test_valid_cc0_row_is_approved(tmp_path):
    result = manifest_validator.validate_row(_row(tmp_path), tmp_path)
    assert result.approved and result.trainable and result.repo_uploadable


def test_unknown_permission_excluded_from_training_and_repo(tmp_path):
    row = _row(tmp_path, ml_training_permission="UNKNOWN", redistribution_permission="UNKNOWN",
               repo_upload_allowed="false")
    result = manifest_validator.validate_row(row, tmp_path)
    assert not result.trainable and not result.repo_uploadable
    assert manifest_validator.trainable_assets([result]) == {}
    bad = manifest_validator.validate_row(_row(tmp_path, redistribution_permission="UNKNOWN"), tmp_path)
    assert not bad.approved                    # repo_upload_allowed=true 인데 권한 미확인
    assert not manifest_validator.validate_row(_row(tmp_path, license_id="UNKNOWN"), tmp_path).approved


def test_cc_by_requires_third_party_notice(tmp_path):
    row = _row(tmp_path, license_id="CC-BY-4.0", license_url="https://creativecommons.org/licenses/by/4.0/",
               creator="Jane Artist", source_url="https://opengameart.org/content/tree-sprite")
    assert not manifest_validator.validate_row(row, tmp_path, "").approved
    notice = "## Tree\n- 저작자: Jane Artist\n- 원본 URL: https://opengameart.org/content/tree-sprite\n"
    assert manifest_validator.validate_row(row, tmp_path, notice).approved


def test_site_name_only_source_is_rejected(tmp_path):
    for url in ("https://opengameart.org", "https://commons.wikimedia.org/", "OpenGameArt", ""):
        assert not manifest_validator.validate_row(_row(tmp_path, source_url=url), tmp_path).approved
    row = _row(tmp_path, source_url="https://commons.wikimedia.org/wiki/File:Tree.png", license_url="")
    assert not manifest_validator.validate_row(row, tmp_path).approved


def test_excluded_licenses(tmp_path):
    for lic in ("CC-BY-NC-4.0", "CC-BY-ND-4.0", "All Rights Reserved", "personal-use-only", "", "CC-BY-SA-4.0"):
        assert license_policy.license_decision(lic)[0] is False
        assert not manifest_validator.validate_row(_row(tmp_path, license_id=lic), tmp_path).approved
    for lic in ("CC0-1.0", "PUBLIC-DOMAIN", "CC-BY-4.0", "OWN-WORK"):
        assert license_policy.license_decision(lic)[0] is True


def test_shortage_is_reported_instead_of_filling_with_unverified_images(tmp_path):
    good = manifest_validator.validate_row(_row(tmp_path), tmp_path)
    unverified = manifest_validator.validate_row(
        _row(tmp_path, asset_id="a2", ml_training_permission="UNKNOWN", repo_upload_allowed="false"), tmp_path)
    labels = [{"asset_id": "a1", "class_label": "normal_2d"}, {"asset_id": "a2", "class_label": "normal_2d"}]
    report = manifest_validator.quantity_report([good, unverified], labels)
    assert report["normal_2d"] == {"verified": 1, "target": 500, "shortage": 499}
    assert report["normal_dot"]["shortage"] == 500


def test_sha256_mismatch_revokes_approval(tmp_path):
    row = _row(tmp_path)
    (tmp_path / "image2d" / "train" / "tree.png").write_bytes(make_png(40, 40))     # 파일이 바뀜
    result = manifest_validator.validate_row(row, tmp_path)
    assert not result.approved and result.needs_reverification
    assert not result.trainable and not result.repo_uploadable
