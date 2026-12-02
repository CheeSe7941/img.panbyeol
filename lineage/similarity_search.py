"""유사 이미지 검색 [1-9-2, 1-9-3]. 유사도만으로 파생 관계를 확정하지 않는다."""
from sqlalchemy import select

import config
from database.models import ImageDNA, Upload
from dna.dna_comparator import hamming_hex


def exact_duplicates(session, upload) -> list:
    """SHA-256이 같은(바이트 단위 동일) 다른 업로드 기록."""
    rows = session.execute(select(Upload).where(Upload.sha256 == upload.sha256, Upload.id != upload.id))
    return rows.scalars().all()


def similar_candidates(session, upload, max_distance: int = None) -> list:
    """Perceptual Hash 거리가 가까운 '유사 후보' 목록. 계보로 저장하지 않는다."""
    if max_distance is None:
        max_distance = config.HEURISTIC_THRESHOLDS["phash_similar_max_distance"]
    mine = session.get(ImageDNA, upload.id)
    if mine is None or not mine.phash:
        return []
    out = []
    rows = session.execute(select(ImageDNA, Upload).join(Upload, Upload.id == ImageDNA.upload_id)
                           .where(ImageDNA.upload_id != upload.id))
    for dna, other in rows:
        distance = hamming_hex(mine.phash, dna.phash)
        if distance is not None and distance <= max_distance:
            out.append({"upload_id": other.id, "original_name": other.original_name,
                        "phash_distance": distance, "sha256_identical": other.sha256 == upload.sha256,
                        "relation": "유사 후보", "confidence": "candidate"})
    return sorted(out, key=lambda c: (c["phash_distance"], c["upload_id"]))
