"""일괄 업로드 개수 제한 [1-2-1, 2-1]. 누적 데이터셋 목표(1,000개)와는 별도 규칙이다."""
import config


class BatchLimitError(ValueError):
    pass


def validate_file_count(file_count: int) -> int:
    if file_count < 1:
        raise BatchLimitError("업로드할 파일이 없습니다. 1개 이상 선택하세요.")
    if file_count > config.MAX_FILES_PER_REQUEST:
        raise BatchLimitError(
            f"한 번에 최대 {config.MAX_FILES_PER_REQUEST}개까지 업로드할 수 있습니다 "
            f"(요청: {file_count}개). 여러 번 나누어 업로드하세요.")
    return file_count
