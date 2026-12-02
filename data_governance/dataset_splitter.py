"""학습·검증·평가 분할 [1-17, 2-16]. 표준 라이브러리만 사용한다.

파일 단위 무작위 분할을 쓰지 않는다. 같은 원본·같은 에셋 팩·파생본은 하나의 group_id로 묶어
항상 같은 split에 둔다. 그룹 분리 때문에 비율이 달라지면 실제 수량을 그대로 보고한다.
"""
import random
from collections import Counter, defaultdict

import config

SPLITS = ("train", "validation", "test")


def target_counts(total: int, ratios: dict = None) -> dict:
    """총 수량의 목표 분할 수량. 500 → 350/75/75."""
    ratios = ratios or config.DATASET_SPLIT_RATIOS
    train = round(total * ratios["train"])
    validation = round(total * ratios["validation"])
    return {"train": train, "validation": validation, "test": total - train - validation}


def split_groups(items, ratios: dict = None, seed: int = None) -> dict:
    """items: [(asset_id, class_label, group_id)] → {asset_id: split}.

    그룹 단위로, 클래스별 목표 대비 부족분이 가장 큰 split에 배치한다.
    """
    seed = config.DATASET_RANDOM_SEED if seed is None else seed
    groups = defaultdict(list)
    class_totals = Counter()
    for asset_id, class_label, group_id in items:
        groups[group_id or f"single:{asset_id}"].append((asset_id, class_label))
        class_totals[class_label] += 1
    targets = {label: target_counts(total, ratios) for label, total in class_totals.items()}
    current = {label: Counter() for label in class_totals}

    order = sorted(groups)
    random.Random(seed).shuffle(order)
    order.sort(key=lambda g: -len(groups[g]))      # 큰 그룹부터 배치(안정 정렬이라 시드 순서 유지)

    assignment = {}
    for group_id in order:
        members = groups[group_id]
        counts = Counter(label for _, label in members)

        def need(split):
            score = 0.0
            for label, n in counts.items():
                target = targets[label][split]
                if target > 0:
                    score += n * (target - current[label][split]) / target
            return score

        best = max(SPLITS, key=need)                 # 동점이면 train → validation → test 순
        for asset_id, label in members:
            assignment[asset_id] = best
            current[label][best] += 1
    return assignment


def split_report(items, assignment: dict) -> dict:
    """클래스별 실제 수량과 목표 수량."""
    actual = defaultdict(Counter)
    totals = Counter()
    for asset_id, class_label, _ in items:
        actual[class_label][assignment[asset_id]] += 1
        totals[class_label] += 1
    return {label: {"actual": {s: actual[label][s] for s in SPLITS},
                    "target": target_counts(totals[label]), "total": totals[label]}
            for label in sorted(totals)}


def find_group_leaks(rows) -> dict:
    """rows: [(asset_id, group_id, split)] → 둘 이상의 split에 걸친 group_id와 해당 split 목록."""
    seen = defaultdict(set)
    for asset_id, group_id, split in rows:
        if split:
            seen[group_id or f"single:{asset_id}"].add(split)
    return {g: sorted(s) for g, s in seen.items() if len(s) > 1}
