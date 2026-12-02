"""SQL Injection 방어 [1-12-6].

이 프로젝트의 모든 질의는 SQLAlchemy ORM 또는 바인딩 파라미터를 사용한다.
SQL 문자열에 사용자 입력을 직접 결합하지 않는다. 아래 함수는 그 규칙을 지키기 위한 도우미다.
"""
from sqlalchemy import text


def bound_query(sql: str, **params):
    """직접 SQL이 꼭 필요할 때: ':name' 자리표시자와 params만 허용한다."""
    for name in params:
        if f":{name}" not in sql:
            raise ValueError(f"자리표시자 :{name} 가 SQL에 없음")
    if any(q in sql for q in ("'", '"', ";")):
        raise ValueError("SQL 문자열에 값이나 여러 문장을 직접 넣지 말고 바인딩 파라미터를 사용하세요")
    return text(sql).bindparams(**params)


def escape_like(term: str, escape: str = "\\") -> str:
    """LIKE 검색어의 와일드카드를 이스케이프한다. column.like(pattern, escape='\\\\') 와 함께 쓴다."""
    return (term.replace(escape, escape + escape).replace("%", escape + "%").replace("_", escape + "_"))
