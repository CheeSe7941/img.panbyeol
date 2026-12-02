"""SQLAlchemy 모델 [1-14]. 모든 질의는 ORM/파라미터 바인딩으로만 수행한다 [1-12-6]."""
from datetime import datetime, timezone

from sqlalchemy import (JSON, Boolean, Column, DateTime, Float, ForeignKey, Integer, String, Text)
from sqlalchemy.orm import declarative_base

Base = declarative_base()


def utcnow():
    return datetime.now(timezone.utc)


class Upload(Base):
    __tablename__ = "uploads"
    id = Column(Integer, primary_key=True)
    original_name = Column(String(255), nullable=False)   # 표시용. 저장 경로로 쓰지 않는다
    stored_name = Column(String(64))                      # 서버가 만든 UUID 파일명 (저장하지 않았으면 NULL)
    format = Column(String(16))
    size = Column(Integer, nullable=False)
    sha256 = Column(String(64), index=True, nullable=False)
    uploaded_at = Column(DateTime(timezone=True), default=utcnow)
    declared_mime = Column(String(100))
    location = Column(String(16), default="uploads")      # uploads / quarantine / rejected / deleted
    duplicate_of = Column(Integer, ForeignKey("uploads.id"))
    source = Column(String(32), default="upload")         # upload / mutation / sanitization


class Scan(Base):
    """검사 1회의 결과 (파일별 분석 결과 저장 항목, 설계서 3장 마지막 문단)."""
    __tablename__ = "scans"
    id = Column(Integer, primary_key=True)
    upload_id = Column(Integer, ForeignKey("uploads.id"), index=True)
    file_name = Column(String(255))
    final_verdict = Column(String(32), nullable=False)
    risk_severity = Column(String(16), nullable=False)
    scan_sensitivity = Column(String(8), nullable=False)
    raw_findings = Column(JSON)
    selected_findings = Column(JSON)
    reference_findings = Column(JSON)
    engine_results = Column(JSON)
    dna = Column(JSON)
    detail = Column(JSON)              # 판정 이유, 보류 사유, GIF 요약 등
    scan_started_at = Column(String(40))
    scan_finished_at = Column(String(40))
    elapsed_ms = Column(Integer)


class ImageDNA(Base):
    __tablename__ = "image_dna"
    upload_id = Column(Integer, ForeignKey("uploads.id"), primary_key=True)
    phash = Column(String(32), index=True)
    dimensions = Column(String(32))
    color_features = Column(JSON)
    alpha_features = Column(JSON)
    metadata_summary = Column(JSON)
    analyzer_version = Column(String(16))
    updated_at = Column(DateTime(timezone=True), default=utcnow)


class GifFrame(Base):
    __tablename__ = "gif_frames"
    id = Column(Integer, primary_key=True)
    upload_id = Column(Integer, ForeignKey("uploads.id"), index=True)
    frame_index = Column(Integer)      # 0부터 시작
    frame_hash = Column(String(32))
    width = Column(Integer)
    height = Column(Integer)
    duration = Column(Integer)
    palette_summary = Column(JSON)


class ScanResult(Base):
    __tablename__ = "scan_results"
    id = Column(Integer, primary_key=True)
    scan_id = Column(Integer, ForeignKey("scans.id"), index=True)
    upload_id = Column(Integer, ForeignKey("uploads.id"), index=True)
    engine = Column(String(32))
    engine_version = Column(String(200))
    status = Column(String(32))
    detection_name = Column(String(200))
    rule_classification = Column(String(64))
    elapsed_ms = Column(Integer)
    raw = Column(JSON)                 # 엔진별 원시 결과 (최종 판정과 구분해 보존)
    scanned_at = Column(String(40))


class FindingRecord(Base):
    __tablename__ = "findings"
    id = Column(Integer, primary_key=True)
    scan_id = Column(Integer, ForeignKey("scans.id"), index=True)
    upload_id = Column(Integer, ForeignKey("uploads.id"), index=True)
    finding_type = Column(String(64))
    severity = Column(String(16))      # 근거 강도: INFO/WEAK/MEDIUM/STRONG
    location = Column(String(255))
    evidence = Column(JSON)
    explanation = Column(Text)
    selected = Column(Boolean, default=False)   # 선택한 민감도에서 주 판정에 반영됐는지


class DatasetSource(Base):
    __tablename__ = "dataset_sources"
    asset_id = Column(String(128), primary_key=True)
    source_url = Column(Text)
    author = Column(String(255))
    title = Column(String(255))
    license_id = Column(String(32))
    license_url = Column(Text)
    collected_at = Column(String(40))
    sha256 = Column(String(64))
    ml_training_permission = Column(String(8), default="UNKNOWN")
    redistribution_permission = Column(String(8), default="UNKNOWN")
    dataset_split = Column(String(16))
    approved = Column(Boolean, default=False)


class Mutation(Base):
    __tablename__ = "mutations"
    id = Column(Integer, primary_key=True)
    parent_id = Column(Integer, ForeignKey("uploads.id"), index=True)
    child_id = Column(Integer, ForeignKey("uploads.id"), index=True)
    mutation_type = Column(String(32))
    parameters = Column(JSON)
    expected_label = Column(String(32))          # 항상 무해한 라벨 (benign_mutation)
    expected_findings = Column(JSON)             # 기대 탐지 항목
    created_at = Column(DateTime(timezone=True), default=utcnow)


class LineageEdge(Base):
    __tablename__ = "lineage_edges"
    id = Column(Integer, primary_key=True)
    source_id = Column(Integer, ForeignKey("uploads.id"), index=True)
    target_id = Column(Integer, ForeignKey("uploads.id"), index=True)
    relation_type = Column(String(32))
    evidence = Column(JSON)
    confidence = Column(String(16))              # confirmed(기록 근거 있음) / candidate(추정)


class Evaluation(Base):
    __tablename__ = "evaluations"
    id = Column(Integer, primary_key=True)
    run_id = Column(String(64), index=True)
    task = Column(String(64))                    # 평가 종류 (악성코드 탐지 평가와 변형 탐지 평가를 분리)
    dataset_split = Column(String(16))
    TP = Column(Integer)
    TN = Column(Integer)
    FP = Column(Integer)
    FN = Column(Integer)
    accuracy = Column(Float)                     # 계산 불가면 NULL
    precision = Column(Float)
    recall = Column(Float)
    f1 = Column(Float)
    fpr = Column(Float)
    detail = Column(JSON)
    created_at = Column(DateTime(timezone=True), default=utcnow)


class Sanitization(Base):
    __tablename__ = "sanitizations"
    id = Column(Integer, primary_key=True)
    original_id = Column(Integer, ForeignKey("uploads.id"), index=True)
    output_id = Column(Integer, ForeignKey("uploads.id"))
    removed_metadata = Column(JSON)
    rescan_status = Column(String(48))
    comparison = Column(JSON)
    created_at = Column(DateTime(timezone=True), default=utcnow)


class AuditLog(Base):
    __tablename__ = "audit_logs"
    id = Column(Integer, primary_key=True)
    actor = Column(String(64))
    action = Column(String(64))
    target_id = Column(String(64))
    result = Column(String(255))
    created_at = Column(DateTime(timezone=True), default=utcnow)


class ScanProfile(Base):
    __tablename__ = "scan_profiles"
    id = Column(Integer, primary_key=True)
    scan_id = Column(Integer, ForeignKey("scans.id"), index=True)
    sensitivity = Column(String(8))
    selected_at = Column(DateTime(timezone=True), default=utcnow)
    analyzer_version = Column(String(16))
    applied_thresholds = Column(JSON)


class DatasetLabel(Base):
    __tablename__ = "dataset_labels"
    id = Column(Integer, primary_key=True)
    asset_id = Column(String(128), index=True)
    class_label = Column(String(32))
    label_source = Column(String(64))
    reviewer = Column(String(64))
    created_at = Column(DateTime(timezone=True), default=utcnow)


class DatasetSplit(Base):
    __tablename__ = "dataset_splits"
    id = Column(Integer, primary_key=True)
    asset_id = Column(String(128), index=True)
    split_name = Column(String(16))
    group_id = Column(String(128), index=True)
    random_seed = Column(Integer)
