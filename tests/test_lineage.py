"""함정 테스트 11, 20: 기록 근거가 있는 계보와 유사 후보의 구분."""
import pytest

from lineage import lineage_graph, lineage_manager, similarity_search
from mutation_lab import mutation_manager, rgb_mutation
from tests.conftest import make_png
from upload import upload_manager


def test_recorded_parent_id_gives_confirmed_relation(session, engines):
    parent = upload_manager.process_batch(session, [("a.png", None, make_png())], None, engines)[0]["upload"]
    made = mutation_manager.create_mutation(session, parent, "rgb", {"count": 3, "delta": 2}, None, engines)
    graph = lineage_graph.build_graph(session, parent)
    edge = [e for e in graph["edges"] if e["target"] == made["child"].id][0]
    assert edge["relation"] == "mutation" and edge["confidence"].startswith("확정")
    assert edge["evidence"]["mutation_id"] == made["mutation"].id
    assert lineage_manager.mutation_history(session, parent.id)[0].child_id == made["child"].id


def test_similarity_alone_is_only_a_candidate_and_is_not_stored(session, engines):
    from database.models import LineageEdge
    original = make_png()
    similar, _ = rgb_mutation.mutate(original, "PNG", count=2, delta=2, seed=5)   # 기록 없이 따로 업로드
    out = upload_manager.process_batch(session, [("a.png", None, original), ("b.png", None, similar)],
                                       None, engines)
    a, b = out[0]["upload"], out[1]["upload"]
    assert a.sha256 != b.sha256
    candidates = similarity_search.similar_candidates(session, a)
    assert [c["upload_id"] for c in candidates] == [b.id] and candidates[0]["relation"] == "유사 후보"
    graph = lineage_graph.build_graph(session, a)
    assert graph["edges"][0]["confidence"].startswith("추정")
    assert session.query(LineageEdge).count() == 0
    with pytest.raises(ValueError):
        lineage_manager.add_recorded_edge(session, a.id, b.id, "similar", {"phash_distance": 1})


def test_exact_duplicates_are_found_by_sha256(session, engines):
    parent = upload_manager.process_batch(session, [("a.png", None, make_png())], None, engines)[0]["upload"]
    made = mutation_manager.create_mutation(session, parent, "extension", {}, None, engines)
    assert [u.id for u in similarity_search.exact_duplicates(session, parent)] == [made["child"].id]
