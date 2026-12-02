"""정상 패턴 이상 탐지 실험 [1-17-4, 2-16].

실행: python -m ml.normal_anomaly_detector
정상 학습 세트의 특징 분포를 학습하고 새 이미지가 그 분포에서 얼마나 벗어나는지 본다.
이상 점수는 악성 확률이 아니다. 악성코드 엔진 결과와 같은 지표로 합치지 않는다.
정상 평가 샘플과 무해한 변형 샘플의 결과는 나누어 보고한다.
"""
import config
from ml import model_card, training_data

NORMAL_LABELS = ["normal_dot", "normal_2d"]
MODEL_NAME = "normal_anomaly_detector"


def fit(X_train):
    from sklearn.ensemble import IsolationForest
    from sklearn.pipeline import make_pipeline
    from sklearn.preprocessing import StandardScaler
    model = make_pipeline(StandardScaler(),
                          IsolationForest(n_estimators=200, random_state=config.DATASET_RANDOM_SEED))
    model.fit(X_train)
    return model


def choose_threshold(model, X_validation, quantile: float = 0.05) -> float:
    """검증 세트(정상) 점수의 하위 5% 지점을 임계값으로 쓴다. 평가 세트는 임계값 선택에 쓰지 않는다."""
    import numpy as np
    return float(np.quantile(model.score_samples(X_validation), quantile))


def flagged_rate(model, threshold: float, X):
    """정상 패턴 이탈로 표시된 비율. 샘플이 없으면 None(계산 불가)."""
    if not len(X):
        return None
    return float((model.score_samples(X) < threshold).mean())


def main() -> int:
    if not config.ENABLE_NORMAL_ANOMALY_DETECTION:
        print("ENABLE_NORMAL_ANOMALY_DETECTION=False")
        return 1
    from evaluation import metrics
    data = training_data.load()
    sets = {s: training_data.features_for(data["samples"][s], NORMAL_LABELS)[0]
            for s in ("train", "validation", "test")}
    mutation_X = training_data.features_for(data["samples"]["test"], ["benign_mutation"])[0]
    if not sets["train"] or not sets["validation"]:
        print("학습 가능한 정상 이미지가 부족해 학습하지 않았습니다.")
        return 1
    model = fit(sets["train"])
    threshold = choose_threshold(model, sets["validation"])
    report = {
        "threshold": threshold,
        "normal_test_flagged_rate": metrics.display(flagged_rate(model, threshold, sets["test"])),
        "benign_mutation_flagged_rate": metrics.display(flagged_rate(model, threshold, mutation_X)),
    }
    import joblib
    out_dir = config.resolve_path("ml/models")
    out_dir.mkdir(parents=True, exist_ok=True)
    joblib.dump({"model": model, "threshold": threshold}, out_dir / f"{MODEL_NAME}.joblib")
    card = model_card.write(
        MODEL_NAME, "정상 이미지 특징 분포 기반의 정상 패턴 이탈 실험 (악성 확률 아님)", NORMAL_LABELS,
        {s: len(X) for s, X in sets.items()} | {"benign_mutation_test": len(mutation_X)}, report,
        limitations=["이상 점수는 '학습한 정상 이미지와 특징이 다르다'는 뜻일 뿐 악성 확률이 아니다.",
                     "정상 평가 샘플 결과와 무해한 변형 샘플 결과를 분리해 보고한다."])
    print(report)
    print("모델 카드:", card)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
