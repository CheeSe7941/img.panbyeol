"""업로드 자원 보호 [1-12-1, 1-12-2]. 제한보다 큰 본문을 메모리에 끝없이 읽지 않는다."""
import config


class UploadTooLarge(ValueError):
    pass


def max_file_bytes() -> int:
    return config.MAX_FILE_SIZE_MB * 1024 * 1024


def max_request_bytes() -> int:
    """요청 전체 본문 상한: 파일 10개 + 폼 필드 여유분."""
    return config.MAX_FILES_PER_REQUEST * max_file_bytes() + 1024 * 1024


async def read_limited(upload_file) -> bytes:
    """제한+1바이트까지만 읽고, 넘으면 UploadTooLarge."""
    limit = max_file_bytes()
    data = await upload_file.read(limit + 1)
    if len(data) > limit:
        raise UploadTooLarge(
            f"파일 크기가 MAX_FILE_SIZE_MB({config.MAX_FILE_SIZE_MB})를 초과하여 저장·디코딩하지 않음")
    return data
