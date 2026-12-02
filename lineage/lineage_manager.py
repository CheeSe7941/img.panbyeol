"""이미지 계보 관리 [1-9, 2-12].

계보가 확정되는 경우는 Mutation Lab의 parent_id 등 기록 근거가 있을 때뿐이다.
유사도만 있는 관계는 '유사 후보'로 표시하고 lineage_edges에 확정으로 저장하지 않는다.
"""
from sqlalchemy import or_, select

from database.models import LineageEdge, Mutation

RECORDED_RELATIONS = {"mutation", "sanitization"}


def add_recorded_edge(session, source_id: int, target_id: int, relation_type: str, evidence: dict):
    """기록 근거가 있는 관계만 confirmed로 저장한다."""
    if relation_type not in RECORDED_RELATIONS or not evidence:
        raise ValueError("기록 근거가 없는 관계는 확정 계보로 저장할 수 없습니다.")
    edge = LineageEdge(source_id=source_id, target_id=target_id, relation_type=relation_type,
                       evidence=evidence, confidence="confirmed")
    session.add(edge)
    return edge


def edges_for(session, upload_id: int) -> list:
    rows = session.execute(select(LineageEdge).where(
        or_(LineageEdge.source_id == upload_id, LineageEdge.target_id == upload_id)))
    return rows.scalars().all()


def connected_edges(session, upload_id: int, limit: int = 200) -> list:
    """upload_id와 기록 근거로 이어진 모든 간선(원본·형제·후손 포함)."""
    seen_nodes, seen_edges, queue = {upload_id}, {}, [upload_id]
    while queue and len(seen_edges) < limit:
        for edge in edges_for(session, queue.pop()):
            seen_edges[edge.id] = edge
            for node in (edge.source_id, edge.target_id):
                if node not in seen_nodes:
                    seen_nodes.add(node)
                    queue.append(node)
    return list(seen_edges.values())


def mutation_history(session, upload_id: int) -> list:
    rows = session.execute(select(Mutation).where(
        or_(Mutation.parent_id == upload_id, Mutation.child_id == upload_id)).order_by(Mutation.id))
    return rows.scalars().all()
