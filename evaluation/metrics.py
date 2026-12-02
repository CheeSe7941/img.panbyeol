"""탐지 성능 지표 [1-8-5~1-8-9, 2-11]. 분모가 0이면 0으로 위장하지 않고 None(계산 불가)을 돌려준다."""
NOT_COMPUTABLE = "계산 불가"


def _div(numerator, denominator):
    return None if denominator == 0 else numerator / denominator


def compute(TP: int, TN: int, FP: int, FN: int) -> dict:
    precision = _div(TP, TP + FP)
    recall = _div(TP, TP + FN)
    if precision is None or recall is None or precision + recall == 0:
        f1 = None
    else:
        f1 = 2 * precision * recall / (precision + recall)
    return {
        "accuracy": _div(TP + TN, TP + TN + FP + FN),
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "fpr": _div(FP, FP + TN),
    }


def display(value) -> str:
    return NOT_COMPUTABLE if value is None else f"{value:.4f}"
