# img.panbyeol

이미지·GIF 보안 포렌식 웹 애플리케이션 (학생 프로젝트). 기능 요구사항·판정 기준·설정값·테스트 기준은
`img.panbyeol_개발설계서.md`가 정의하며 코드는 그 규칙을 구현한다.

- 지원 형식: PNG · JPG/JPEG · GIF (확장자·MIME·시그니처·디코더를 서로 대조)
- 외부 엔진(ClamAV·YARA)의 탐지 결과와 자체 이미지 구조 분석 결과를 구분한다.
- RGB·LSB·Alpha 이상, 해시 차이, 메타데이터 변경만으로 악성코드라고 판정하지 않는다.
- 실제 악성코드를 만들거나 유포하지 않는다. Mutation Lab은 무해한 테스트 문자열·메타데이터·픽셀만 다룬다.

## 설치와 실행

```bash
python -m venv .venv
.venv/bin/pip install -r requirements.txt      # Windows: .venv\Scripts\pip
cp .env.example .env                           # 필요하면 값 수정 (.env 는 커밋하지 않는다)
python main.py                                 # http://127.0.0.1:8000
pytest                                         # 테스트
```

PyCharm에서는 프로젝트 폴더를 열고 인터프리터를 `.venv`로 지정한 뒤 `main.py`를 실행한다.

## 검사 엔진

'안전' 판정에는 ClamAV와 YARA 검사가 모두 완료되어야 한다. 엔진이 없거나 실패하면 **분석 보류/Unknown**이다.

- ClamAV: `clamd`를 실행하고 `.env`의 `CLAMAV_HOST`/`CLAMAV_PORT`(TCP)로 연결한다.
- YARA: `rules/*.yar` 를 읽는다. 기본 규칙은 모두 휴리스틱·테스트 규칙이다.
  악성코드 확정 규칙은 meta에 `classification = "malware_confirmed"`를 쓰고
  `rules/approved_rules.json`에 `{"파일명": "규칙 파일 SHA-256"}`으로 승인 등록해야 확정 탐지로 처리된다.

## 판정

우선순위: 악성코드 탐지 → 비정상 → 분석 보류 → 취약 의심 → 안전. 판정은 `취약 의심/Medium`처럼 위험도와 함께 표시한다.
규칙별 근거 강도는 `scanner/findings.py`, 판정 로직은 `scanner/verdict.py`, 전체 흐름은 `scanner/pipeline.py`에 있다.
검사 민감도(LOW/MEDIUM/HIGH)는 자체 휴리스틱 근거의 표시 범위만 바꾸며 필수 검사를 끄지 않는다.

## 데이터셋과 학습

- `dataset/manifests/DATASET_LICENSES.csv`, `DATASET_LABELS.csv`, `THIRD_PARTY_NOTICES.md`로 출처·권리·라벨을 관리한다.
  매니페스트의 `filename`은 `dataset/` 기준 상대 경로다 (예: `dot/train/cat_01.png`).
- 검증: `python -m data_governance.manifest_validator` (권리 확인 수량과 부족 수량을 보고)
- 도트/2D 분류: `python -m ml.dot_2d_classifier` · 정상 패턴 이상 탐지: `python -m ml.normal_anomaly_detector`
- 무해한 변형 탐지 평가: `python -m evaluation.evaluation_runner`
- 정상 이미지 1,000개는 유형 분류·정상 패턴 학습용이다. 악성코드 탐지 모델은 학습하지 않는다
  (`ENABLE_MALWARE_ML_CLASSIFIER = False`). 현재 저장소에는 데이터가 들어 있지 않다(권리 확인된 이미지를 직접 추가해야 한다).

## 한계

- 설치된 엔진과 규칙이 아는 위협만 검사한다. 미지의 악성코드까지 탐지하지 못한다.
- 위험도 등급과 휴리스틱 임계값은 프로젝트 초기 규칙이며 검증된 확률이나 표준 점수가 아니다.
- 안전 재생성의 격리는 별도 프로세스 + 시간·메모리 제한까지다. 네트워크 차단은 OS(컨테이너·방화벽)에서 설정해야 한다.
- 웹 취약점 점검(ZAP·Burp)은 직접 소유·허가한 로컬 개발 서버에만 수행한다.
