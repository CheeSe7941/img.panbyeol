"""모델 카드 [1-17-10]: 목적·데이터 수·라벨·분할·한계·라이브러리 버전을 기록한다.

모델이 실제로 학습한 범위보다 넓은 성능을 주장하지 않는다.
"""
import json
from datetime import datetime, timezone
from pathlib import Path

import config

COMMON_LIMITATIONS = [
    "이 모델은 악성코드 탐지 모델이 아니다. 정상 이미지로만 학습했으며 악성 여부를 학습하지 않았다.",
    "1,000개 규모 데이터는 학생 프로젝트의 개념 증명용이다. 다른 종류의 이미지와 환경으로 일반화된 성능을 보장하지 않는다.",
    "평가 세트는 최종 측정에만 사용했다. 평가 결과를 보고 모델을 반복 조정하지 않는다.",
]


def library_versions() -> dict:
    versions = {}
    for name in ("sklearn", "numpy", "PIL"):
        try:
            versions[name] = __import__(name).__version__
        except Exception:
            versions[name] = "미설치"
    return versions


def write(model_name: str, purpose: str, labels: list, split_counts: dict, metrics: dict,
          limitations: list = None, extra: dict = None, out_dir=None) -> Path:
    if not config.ENABLE_MALWARE_ML_CLASSIFIER and "malware" in model_name.lower():
        raise ValueError("악성코드 분류 모델은 구현 대상이 아니다(ENABLE_MALWARE_ML_CLASSIFIER=False).")
    out_dir = Path(out_dir or config.resolve_path("ml/models"))
    out_dir.mkdir(parents=True, exist_ok=True)
    card = {
        "model_name": model_name, "purpose": purpose, "labels": labels,
        "split_counts": split_counts, "metrics": metrics,
        "limitations": COMMON_LIMITATIONS + list(limitations or []),
        "library_versions": library_versions(),
        "analyzer_version": config.ANALYZER_VERSION, "random_seed": config.DATASET_RANDOM_SEED,
        "created_at": datetime.now(timezone.utc).isoformat(), **(extra or {}),
    }
    path = out_dir / f"{model_name}_model_card.json"
    path.write_text(json.dumps(card, ensure_ascii=False, indent=2), encoding="utf-8")
    return path
