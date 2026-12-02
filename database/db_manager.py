"""DB 연결 관리. 기본은 storage/ 아래의 SQLite 파일이다."""
from contextlib import contextmanager

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

import config
from database.models import Base

_engine = None
_Session = None


def configure(url: str = None):
    """엔진을 (다시) 만든다. 테스트에서는 임시 DB URL을 넘긴다."""
    global _engine, _Session
    url = url or config.database_url()
    if url.startswith("sqlite:///") and ":memory:" not in url:
        from pathlib import Path
        Path(url[len("sqlite:///"):]).parent.mkdir(parents=True, exist_ok=True)
    kwargs = {"connect_args": {"check_same_thread": False}} if url.startswith("sqlite") else {}
    _engine = create_engine(url, **kwargs)
    _Session = sessionmaker(bind=_engine, expire_on_commit=False)
    Base.metadata.create_all(_engine)
    return _engine


def init_db():
    if _engine is None:
        configure()


def new_session():
    init_db()
    return _Session()


@contextmanager
def session_scope():
    session = new_session()
    try:
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


def get_session():
    """FastAPI 의존성."""
    with session_scope() as session:
        yield session
