"""관계 그래프 [1-9-6]: 노드·간선과 함께 관계 근거와 신뢰 수준을 표시한다."""
import math

from database.models import Upload
from lineage import lineage_manager, similarity_search


def build_graph(session, upload) -> dict:
    nodes, edges = {}, []

    def add_node(upload_id):
        if upload_id not in nodes:
            row = session.get(Upload, upload_id)
            nodes[upload_id] = {"id": upload_id, "label": row.original_name if row else "?",
                                "sha256": row.sha256 if row else None, "focus": upload_id == upload.id}

    add_node(upload.id)
    for edge in lineage_manager.connected_edges(session, upload.id):
        add_node(edge.source_id)
        add_node(edge.target_id)
        edges.append({"source": edge.source_id, "target": edge.target_id, "relation": edge.relation_type,
                      "confidence": "확정(기록 근거)", "evidence": edge.evidence})
    for dup in similarity_search.exact_duplicates(session, upload):
        add_node(dup.id)
        edges.append({"source": upload.id, "target": dup.id, "relation": "exact_duplicate",
                      "confidence": "확정(SHA-256 동일)", "evidence": {"sha256": upload.sha256}})
    recorded = {frozenset((e["source"], e["target"])) for e in edges}
    for cand in similarity_search.similar_candidates(session, upload):
        if frozenset((upload.id, cand["upload_id"])) in recorded:
            continue
        add_node(cand["upload_id"])
        edges.append({"source": upload.id, "target": cand["upload_id"], "relation": "유사 후보",
                      "confidence": "추정(유사도만 존재)",
                      "evidence": {"phash_distance": cand["phash_distance"],
                                   "note": "Perceptual Hash 유사도만으로 파생 관계를 확정하지 않는다."}})
    return {"nodes": list(nodes.values()), "edges": edges}


def render_png(graph: dict) -> bytes:
    """그래프를 원형 배치로 그린 PNG. 실선=기록 근거, 점선=추정."""
    import io
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    nodes = graph["nodes"]
    pos = {}
    for i, node in enumerate(nodes):
        angle = 2 * math.pi * i / max(len(nodes), 1)
        pos[node["id"]] = (math.cos(angle), math.sin(angle))
    fig, ax = plt.subplots(figsize=(6, 6), dpi=100)
    for edge in graph["edges"]:
        (x1, y1), (x2, y2) = pos[edge["source"]], pos[edge["target"]]
        guessed = edge["confidence"].startswith("추정")
        ax.annotate("", xy=(x2, y2), xytext=(x1, y1),
                    arrowprops={"arrowstyle": "->", "linestyle": "--" if guessed else "-",
                                "color": "gray" if guessed else "black"})
    for node in nodes:
        x, y = pos[node["id"]]
        ax.scatter([x], [y], s=500, c="tab:orange" if node["focus"] else "tab:blue", zorder=3)
        ax.text(x, y, f"#{node['id']}", ha="center", va="center", color="white", zorder=4)
    ax.set_title("Lineage graph (solid = recorded, dashed = similarity candidate)")
    ax.set_xlim(-1.4, 1.4)
    ax.set_ylim(-1.4, 1.4)
    ax.axis("off")
    buf = io.BytesIO()
    fig.savefig(buf, format="png", bbox_inches="tight")
    plt.close(fig)
    return buf.getvalue()
