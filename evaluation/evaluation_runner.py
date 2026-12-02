"""탐지 성능 평가 실행 [1-8, 2-11].

- 무해한 변형 탐지 평가: 양성 = benign_mutation(기대 탐지 항목이 있는 변형), 음성 = 정상 이미지.
  '탐지'는 취약 의심 또는 비정상 판정을 뜻한다. 이것은 악성코드 탐지 성능이 아니다.
- 악성코드 엔진 연동 확인(EICAR)은 별도 함수로 수행하고 위 집계에 섞지 않는다.
"""
import uuid

import config
from database.models import Evaluation
from evaluation import confusion_matrix, metrics
from scanner import pipeline, verdict

POSITIVE = "benign_mutation"
TASK_MUTATION = "benign_mutation_detection"
DETECTED_VERDICTS = {verdict.SUSPICIOUS, verdict.ABNORMAL}


def run_mutation_detection(samples, sensitivity=None, engines=None) -> dict:
    """samples: LabeledSample 목록(정답 라벨이 미리 고정됨). 혼동 행렬·지표·파일별 검사 시간을 돌려준다."""
    if not config.ENABLE_EVALUATION:
        raise RuntimeError("평가 기능이 비활성화되어 있습니다.")
    y_true, y_pred, per_file = [], [], []
    for sample in samples:
        if sample.label is None:
            raise ValueError("정답 라벨이 확정되지 않은 샘플은 평가할 수 없습니다.")
        result = pipeline.analyze_bytes(sample.data, sample.name, None, sensitivity, engines)
        truth = POSITIVE if sample.label == POSITIVE else "normal"
        pred = POSITIVE if result["final_verdict"] in DETECTED_VERDICTS else "normal"
        y_true.append(truth)
        y_pred.append(pred)
        per_file.append({"name": sample.name, "label": sample.label, "verdict": result["display"],
                         "scan_time_ms": result["elapsed_ms"], "size_bytes": result["size_bytes"],
                         "frame_count": (result.get("gif_summary") or {}).get("decoded_frame_count", 1)})
    cm = confusion_matrix.build(y_true, y_pred, positive_label=POSITIVE)
    values = metrics.compute(**cm)
    return {"task": TASK_MUTATION, "confusion_matrix": cm, "metrics": values,
            "metrics_display": {k: metrics.display(v) for k, v in values.items()},
            "per_file": per_file, "sensitivity": verdict.validate_sensitivity(sensitivity),
            "note": "무해한 변형 탐지 평가다. 악성코드 탐지 성능으로 표현하지 않는다."}


def run_engine_integration_check(test_file_bytes: bytes, engines=None) -> dict:
    """백신 연동 확인: EICAR 같은 표준 테스트 파일을 '별도 파일'로 검사한다. 혼동 행렬에 넣지 않는다."""
    result = pipeline.analyze_bytes(test_file_bytes, "engine-test.txt", "text/plain", None, engines)
    return {"task": "engine_integration_check", "engine_results": result["engine_results"],
            "detected": any(r.get("status") == "DETECTED" for r in result["engine_results"]),
            "note": "엔진 연동 확인용이다. 이미지 학습·평가 샘플이나 실제 악성 이미지로 계산하지 않는다."}


def save(session, outcome: dict, dataset_split: str = "test", run_id: str = None) -> Evaluation:
    cm, m = outcome["confusion_matrix"], outcome["metrics"]
    record = Evaluation(run_id=run_id or uuid.uuid4().hex, task=outcome["task"], dataset_split=dataset_split,
                        TP=cm["TP"], TN=cm["TN"], FP=cm["FP"], FN=cm["FN"],
                        accuracy=m["accuracy"], precision=m["precision"], recall=m["recall"],
                        f1=m["f1"], fpr=m["fpr"],
                        detail={"per_file": outcome["per_file"], "sensitivity": outcome["sensitivity"],
                                "note": outcome["note"]})
    session.add(record)
    session.flush()
    return record


def main() -> int:
    """실행: python -m evaluation.evaluation_runner — 평가(test) 세트로 무해한 변형 탐지 평가를 수행한다."""
    from database import db_manager
    from evaluation import dataset_manager
    data = dataset_manager.load_split("test")
    samples = data["normal"] + data["benign_mutation"]
    if not samples:
        print("평가 세트에 샘플이 없습니다. 매니페스트와 라벨을 먼저 준비하세요.")
        return 1
    outcome = run_mutation_detection(samples)
    with db_manager.session_scope() as session:
        save(session, outcome)
    print(outcome["confusion_matrix"], outcome["metrics_display"])
    print(outcome["note"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
