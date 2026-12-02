# img.panbyeol/config.py
"""프로젝트 설정. 값의 의미와 근거는 img.panbyeol_개발설계서.md 3장을 따른다.

비밀값은 여기에 쓰지 않는다. 환경변수 또는 .env 파일에서 읽는다.
"""
import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent


def _load_dotenv(path: Path) -> None:
    """.env 파일이 있으면 읽는다(이미 설정된 환경변수는 덮어쓰지 않는다)."""
    if not path.is_file():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


_load_dotenv(BASE_DIR / ".env")

PROJECT_NAME = "img.panbyeol"
ANALYZER_VERSION = "0.1.0"

# 업로드 및 데이터셋
MAX_FILES_PER_REQUEST = 10
MAX_FILE_SIZE_MB = 10
TARGET_NORMAL_DATASET = 1000
TARGET_DOT_DATASET = 500
TARGET_IMAGE2D_DATASET = 500
ALLOWED_FORMATS = {"PNG", "JPEG", "GIF"}

# 디코딩 자원 제한: 프로젝트 초기 기본값 (보안 표준의 보편적 수치가 아니다)
MAX_IMAGE_PIXELS = 40_000_000
MAX_GIF_FRAMES = 200
MAX_GIF_TOTAL_PIXELS = 100_000_000
SCAN_TIMEOUT_SECONDS = 30

# 분석 기능
ENABLE_SHA256 = True
ENABLE_PHASH = True
ENABLE_COLOR_DNA = True
ENABLE_LSB_ANALYSIS = True
ENABLE_ALPHA_ANALYSIS = True
ENABLE_GIF_ANALYSIS = True
ENABLE_CLAMAV = True
ENABLE_YARA = True
ENABLE_MUTATION_LAB = True
ENABLE_EVALUATION = True
ENABLE_LINEAGE = True
ENABLE_SANITIZATION = True

# 보안 단계(검사 민감도): LOW / MEDIUM / HIGH / IMPOSSIBLE — 높을수록 허용 범위가 좁다
ALLOWED_SCAN_SENSITIVITIES = {"LOW", "MEDIUM", "HIGH", "IMPOSSIBLE"}
SECURITY_LEVELS = ["LOW", "MEDIUM", "HIGH", "IMPOSSIBLE"]
DEFAULT_SCAN_SENSITIVITY = "MEDIUM"

# 학습 및 데이터셋 분리
DATASET_SPLIT_RATIOS = {"train": 0.70, "validation": 0.15, "test": 0.15}
DATASET_RANDOM_SEED = 42
ENABLE_DOT_2D_CLASSIFICATION = True
ENABLE_NORMAL_ANOMALY_DETECTION = True
ENABLE_MALWARE_ML_CLASSIFIER = False

# 공개 데이터셋 라이선스 정책
ALLOWED_DATASET_LICENSES = {"CC0-1.0", "PUBLIC-DOMAIN", "CC-BY-4.0"}
ALLOW_CC_BY_SA_AFTER_REVIEW = False
REQUIRE_ML_TRAINING_PERMISSION = True
REQUIRE_PUBLIC_REDISTRIBUTION_PERMISSION = True
# 사용자가 직접 제작한 도트 이미지에 쓰는 표기 (제작자·제작일·공개 동의를 기록해야 한다) [1-18-8]
OWN_WORK_LICENSE_ID = "OWN-WORK"

# 안전 판정에 필요한 필수 검사 엔진
REQUIRED_ENGINES_FOR_SAFE = {"clamav", "yara"}

# 저장 위치: 웹 공개 디렉터리 밖에 둔다.
UPLOAD_DIR = "storage/uploads"
QUARANTINE_DIR = "storage/quarantine"
REPORT_DIR = "reports"
DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./storage/img_panbyeol.db")
DATASET_DIR = "dataset"

# 검사 엔진 연결 (환경변수)
CLAMAV_HOST = os.getenv("CLAMAV_HOST", "127.0.0.1")
CLAMAV_PORT = int(os.getenv("CLAMAV_PORT", "3310"))
# clamd 유닉스 소켓 경로. 값이 있으면 TCP 대신 이 소켓으로 연결한다 (예: /var/run/clamav/clamd.ctl)
CLAMAV_SOCKET = os.getenv("CLAMAV_SOCKET", "")
YARA_RULES_PATH = os.getenv("YARA_RULES_PATH", "./rules")
YARA_APPROVED_RULES_FILE = "approved_rules.json"

# 웹 서버 주소. 기본은 이 PC에서만 접속(127.0.0.1). 같은 공유기(LAN)의 다른 PC에서 접속하려면 0.0.0.0
APP_HOST = os.getenv("APP_HOST", "127.0.0.1")
APP_PORT = int(os.getenv("APP_PORT", "8000"))

# 관리자 인증 (값은 .env에만 둔다. 비밀번호가 없으면 관리자 기능은 비활성화된다)
ADMIN_USERNAME = os.getenv("ADMIN_USERNAME", "admin")
ADMIN_PASSWORD = os.getenv("ADMIN_PASSWORD", "")
SECRET_KEY = os.getenv("SECRET_KEY", "")  # 비어 있으면 프로세스 시작 시 임의 생성

# 무해한 테스트 마커 (Mutation Lab 전용, 실행 불가능한 ASCII 문자열)
LSB_TEST_MARKER = "IMGPANBYEOL-LSB-TEST:"
TRAILING_TEST_MARKER = "IMGPANBYEOL-TRAILING-TEST:"
RGB_TEST_MARKER = "IMGPANBYEOL-RGB-TEST:"
ALPHA_TEST_MARKER = "IMGPANBYEOL-ALPHA-TEST:"
GIF_FRAME_TEST_MARKER = "IMGPANBYEOL-GIF-TEST:"
GIF_FRAME_CHUNK_BYTES = 8      # GIF 프레임 하나에 나누어 기록하는 바이트 수
MAX_TEST_TEXT_LENGTH = 64

# 자체 휴리스틱 임계값: 프로젝트 초기 규칙이며 검증된 확률이 아니다. scan_profiles에 함께 저장한다.
HEURISTIC_THRESHOLDS = {
    "phash_similar_max_distance": 10,
    "metadata_large_bytes": 65536,
    "lsb_ratio_tolerance": 0.02,
    "lsb_adjacent_tolerance": 0.03,
    "lsb_min_pixels": 4096,
    "lsb_upper_bit_structure_min": 0.60,
}

# 민감도별로 주 판정에 반영하는 근거 강도 [1-15, 2-14]
SENSITIVITY_SELECTION = {
    "LOW": ["STRONG"],
    "MEDIUM": ["STRONG", "MEDIUM"],
    "HIGH": ["STRONG", "MEDIUM", "WEAK"],
    "IMPOSSIBLE": ["STRONG", "MEDIUM", "WEAK"],
}

# 보안 단계별 업로드 허용 정책 (scanner/admission.py 가 적용).
# 확정 악성코드·미지원 형식·크기 초과는 여기와 무관하게 모든 단계에서 차단한다.
# block_suspicious_from: 이 위험도 이상의 '취약 의심'을 차단 (None이면 차단하지 않음)
ADMISSION_POLICY = {
    "LOW":        {"block_abnormal": False, "block_hold": False, "block_suspicious_from": None,     "block_metadata": False},
    "MEDIUM":     {"block_abnormal": True,  "block_hold": False, "block_suspicious_from": "High",   "block_metadata": False},
    "HIGH":       {"block_abnormal": True,  "block_hold": True,  "block_suspicious_from": "Medium", "block_metadata": False},
    "IMPOSSIBLE": {"block_abnormal": True,  "block_hold": True,  "block_suspicious_from": "Low",    "block_metadata": True},
}


def resolve_path(p) -> Path:
    """상대 경로를 프로젝트 폴더 기준 절대 경로로 바꾼다."""
    p = Path(p)
    return p if p.is_absolute() else (BASE_DIR / p)


def database_url() -> str:
    prefix = "sqlite:///./"
    if DATABASE_URL.startswith(prefix):
        return "sqlite:///" + str(BASE_DIR / DATABASE_URL[len(prefix):])
    return DATABASE_URL
