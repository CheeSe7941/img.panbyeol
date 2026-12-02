"""Image Mutation Lab 관리 [1-7, 2-10].

- 만들어지는 샘플은 모두 무해한 변형이며 라벨은 benign_mutation으로 고정한다.
- 원본 ID, 변형 종류, 파라미터, 기대 탐지 항목, 생성 시각을 기록한다.
- 변형 샘플이 탐지되더라도 악성코드 탐지로 계산하지 않는다.
- 실제 악성코드나 실행 페이로드를 생성·삽입하는 기능은 없다.
"""
import io
import os

import config
from database.models import DatasetLabel, DatasetSplit, LineageEdge, Mutation
from mutation_lab import (channel_test_generator, gif_mutation, lsb_test_generator, metadata_mutation, rgb_mutation,
                          trailing_data_test)
from upload import file_validator, upload_manager

EXPECTED_LABEL = "benign_mutation"

# 변형 종류별 기대 분석 항목 [1-7]
EXPECTED_FINDINGS = {
    "rgb": ["visual_dna_diff", "color_dna_diff", "binary_dna_diff"],
    "lsb": ["lsb_test_marker"],
    "rgb_data": ["rgb_test_marker"],
    "alpha": ["alpha_test_marker"],
    "gif_frames": ["gif_frame_test_marker"],
    "metadata": ["metadata_dna_diff"],
    "trailing": ["trailing_data"],
    "extension": ["format_mismatch"],
    "gif": ["frame_dna_diff"],
    "reencode": ["binary_dna_diff", "visual_dna_similar"],
}
_OTHER_EXT = {"PNG": ".jpg", "JPEG": ".png", "GIF": ".png"}


class MutationError(ValueError):
    pass


def _reencode(data: bytes, fmt: str, quality: int = 80):
    from PIL import Image
    im = Image.open(io.BytesIO(data))
    buf = io.BytesIO()
    if fmt == "JPEG":
        quality = max(30, min(int(quality), 95))
        im.convert("RGB").save(buf, "JPEG", quality=quality)
        return buf.getvalue(), {"quality": quality}
    if fmt == "PNG":
        im.save(buf, "PNG", compress_level=1, optimize=False)
        return buf.getvalue(), {"compress_level": 1}
    im.save(buf, "GIF", save_all=True)
    return buf.getvalue(), {"save_all": True}


def build_mutation(data: bytes, fmt: str, original_name: str, mutation_type: str, params: dict):
    """(새 바이트, 새 표시 파일명, 기록할 파라미터)를 만든다. DB에 의존하지 않는다."""
    params = dict(params or {})
    stem = os.path.splitext(original_name)[0] or "image"
    ext = file_validator.FORMAT_EXTENSIONS[fmt]
    if mutation_type == "rgb":
        out, used = rgb_mutation.mutate(data, fmt, params.get("count", 16), params.get("delta", 8),
                                        int(params.get("seed", 0)))
        if fmt == "GIF":
            ext = ".png"
    elif mutation_type == "lsb":
        out, used = lsb_test_generator.embed(data, params.get("text"))
        ext = ".png"
    elif mutation_type == "rgb_data":
        out, used = channel_test_generator.embed_rgb_values(data, params.get("text"))
        ext = ".png"
    elif mutation_type == "alpha":
        out, used = channel_test_generator.embed_alpha(data, params.get("text"))
        ext = ".png"
    elif mutation_type == "gif_frames":
        if fmt != "GIF":
            raise MutationError("GIF 프레임 은닉 테스트는 GIF 원본에만 적용할 수 있습니다.")
        out, used = channel_test_generator.embed_gif_frames(data, params.get("text") or "frames")
    elif mutation_type == "metadata":
        out, used = metadata_mutation.mutate(data, fmt, params.get("mode", "add"), params.get("text"))
    elif mutation_type == "trailing":
        out, used = trailing_data_test.append(data, params.get("text"))
    elif mutation_type == "extension":
        out, used = data, {"from": ext, "to": _OTHER_EXT[fmt]}
        ext = _OTHER_EXT[fmt]
    elif mutation_type == "gif":
        if fmt != "GIF":
            raise MutationError("GIF 변형은 GIF 원본에만 적용할 수 있습니다.")
        out, used = gif_mutation.mutate(data, params.get("mode", "reverse"),
                                        params.get("duration_ms", 120), params.get("colors", 16))
    elif mutation_type == "reencode":
        out, used = _reencode(data, fmt, params.get("quality", 80))
    else:
        raise MutationError(f"알 수 없는 변형 종류: {mutation_type!r}. 허용: {sorted(EXPECTED_FINDINGS)}")
    return out, f"{stem}__{mutation_type}{ext}", used


def create_mutation(session, parent, mutation_type: str, params: dict = None,
                    sensitivity=None, engines=None):
    """원본(parent) 업로드에서 무해한 변형 샘플을 만들고 기록·검사한다."""
    if not config.ENABLE_MUTATION_LAB:
        raise MutationError("Mutation Lab이 비활성화되어 있습니다.")
    if parent.format not in config.ALLOWED_FORMATS:
        raise MutationError("허용 형식의 원본에만 변형을 적용할 수 있습니다.")
    data = upload_manager.read_bytes(parent)
    try:
        out, name, used = build_mutation(data, parent.format, parent.original_name, mutation_type, params)
    except MutationError:
        raise
    except ValueError as exc:
        raise MutationError(str(exc))
    if len(out) > config.MAX_FILE_SIZE_MB * 1024 * 1024:
        raise MutationError("변형 결과가 파일 크기 제한을 초과합니다.")

    child, _ = upload_manager.store_bytes(session, out, name, source="mutation", force_new_row=True)
    mutation = Mutation(parent_id=parent.id, child_id=child.id, mutation_type=mutation_type,
                        parameters=used, expected_label=EXPECTED_LABEL,
                        expected_findings=EXPECTED_FINDINGS[mutation_type])
    session.add(mutation)
    session.flush()
    session.add(LineageEdge(source_id=parent.id, target_id=child.id, relation_type="mutation",
                            evidence={"mutation_id": mutation.id, "mutation_type": mutation_type,
                                      "basis": "Mutation Lab parent_id 기록"},
                            confidence="confirmed"))
    # 정답 라벨과 그룹: 파생본은 원본과 같은 group_id로 묶어 같은 분할에 두게 한다 [1-8-11]
    group = session.query(DatasetSplit).filter(DatasetSplit.asset_id == f"upload:{parent.id}").first()
    group_id = group.group_id if group else f"upload:{parent.id}"
    session.add(DatasetLabel(asset_id=f"upload:{child.id}", class_label=EXPECTED_LABEL,
                             label_source="mutation_lab", reviewer="system"))
    session.add(DatasetSplit(asset_id=f"upload:{child.id}", split_name=group.split_name if group else None,
                             group_id=group_id, random_seed=config.DATASET_RANDOM_SEED))
    scan, result = upload_manager.scan_upload(session, child, sensitivity, engines, data=out, filename=name,
                                              mime="")
    return {"mutation": mutation, "child": child, "scan": scan, "result": result}
