"""혼동 행렬 [1-8-1~1-8-4]. 정답 라벨은 평가 전에 확정되어 있어야 한다."""


def build(y_true: list, y_pred: list, positive_label) -> dict:
    """같은 평가 작업 안에서 하나의 양성 정의(positive_label)를 일관되게 적용한다."""
    if len(y_true) != len(y_pred):
        raise ValueError("정답 라벨 수와 예측 수가 다릅니다.")
    if any(label is None for label in y_true):
        raise ValueError("정답 라벨이 확정되지 않은 샘플이 있습니다.")
    cm = {"TP": 0, "TN": 0, "FP": 0, "FN": 0}
    for truth, pred in zip(y_true, y_pred):
        actual, predicted = truth == positive_label, pred == positive_label
        cm["TP" if actual and predicted else "FN" if actual else "FP" if predicted else "TN"] += 1
    return cm
