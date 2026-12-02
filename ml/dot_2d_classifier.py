"""도트/2D 유형 분류 실험 [1-17-3, 2-16].

실행: python -m ml.dot_2d_classifier
normal_dot 과 normal_2d 두 클래스 분류다. 이 성능은 악성코드 탐지 정확도가 아니다.
학습 세트로 학습하고, 검증 세트로 모델을 고르고, 평가 세트는 마지막에 한 번만 측정한다.
"""
import config
from evaluation import confusion_matrix, metrics
from ml import model_card, training_data

LABELS = ["normal_dot", "normal_2d"]
MODEL_NAME = "dot_2d_classifier"


def candidates():
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.linear_model import LogisticRegression
    from sklearn.pipeline import make_pipeline
    from sklearn.preprocessing import StandardScaler
    seed = config.DATASET_RANDOM_SEED
    return {
        "logistic_regression": make_pipeline(StandardScaler(), LogisticRegression(max_iter=1000)),
        "random_forest": RandomForestClassifier(n_estimators=200, random_state=seed),
    }


def train_and_evaluate(train, validation, test) -> dict:
    """각 인자는 (X, y). 검증 정확도로 모델을 고르고 평가 세트는 한 번만 사용한다."""
    (Xtr, ytr), (Xva, yva), (Xte, yte) = train, validation, test
    if len(set(ytr)) < 2:
        raise training_data.TrainingDataError("학습 세트에 두 클래스가 모두 있어야 합니다.")
    best_name, best_model, best_acc, validation_scores = None, None, -1.0, {}
    for name, model in candidates().items():
        model.fit(Xtr, ytr)
        acc = float((model.predict(Xva) == _array(yva)).mean()) if len(yva) else 0.0
        validation_scores[name] = acc
        if acc > best_acc:
            best_name, best_model, best_acc = name, model, acc
    cm = confusion_matrix.build(list(yte), list(best_model.predict(Xte)), positive_label="normal_dot")
    return {"model": best_model, "selected_model": best_name, "validation_accuracy": validation_scores,
            "test_confusion_matrix": cm, "test_metrics": metrics.compute(**cm),
            "positive_label": "normal_dot"}


def _array(values):
    import numpy as np
    return np.asarray(values)


def main() -> int:
    if not config.ENABLE_DOT_2D_CLASSIFICATION:
        print("ENABLE_DOT_2D_CLASSIFICATION=False")
        return 1
    data = training_data.load()
    for label, q in data["quantity"].items():
        print(f"{label}: 권리 확인 {q['verified']}개 / 목표 {q['target']}개 (부족 {q['shortage']}개)")
    sets = {s: training_data.features_for(data["samples"][s], LABELS)[:2] for s in ("train", "validation", "test")}
    counts = {s: {label: sets[s][1].count(label) for label in LABELS} for s in sets}
    print("실제 분할 수량:", counts)
    if not sets["train"][0] or not sets["test"][0]:
        print("학습 가능한(권리 확인 + 라벨 + 분할 완료) 이미지가 부족해 학습하지 않았습니다.")
        return 1
    result = train_and_evaluate(sets["train"], sets["validation"], sets["test"])
    import joblib
    out_dir = config.resolve_path("ml/models")
    out_dir.mkdir(parents=True, exist_ok=True)
    joblib.dump(result["model"], out_dir / f"{MODEL_NAME}.joblib")
    shown = {k: metrics.display(v) for k, v in result["test_metrics"].items()}
    card = model_card.write(
        MODEL_NAME, "정상 도트 이미지와 정상 2D 이미지의 유형 분류 (악성코드 탐지 아님)", LABELS, counts,
        {"selected_model": result["selected_model"], "validation_accuracy": result["validation_accuracy"],
         "test_confusion_matrix": result["test_confusion_matrix"], "test_metrics": shown},
        extra={"excluded_assets": len(data["excluded"])})
    print("선택 모델:", result["selected_model"], "| 평가 세트 지표(도트/2D 분류):", shown)
    print("모델 카드:", card)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
