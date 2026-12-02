"""함정 테스트 8, 16, 17, 20, 36: 무해한 변형, 기록, 라벨."""
import pytest

import config
from database.models import DatasetLabel, LineageEdge, Mutation
from mutation_lab import mutation_manager, text_policy
from scanner import verdict
from tests.conftest import make_gif, make_jpeg, make_png
from upload import upload_manager


def _upload(session, engines, data=None, name="base.png"):
    return upload_manager.process_batch(session, [(name, None, data or make_png())], None, engines)[0]["upload"]


def test_lsb_test_string_is_recorded_as_hiding_test_not_malware(session, engines):
    parent = _upload(session, engines)
    made = mutation_manager.create_mutation(session, parent, "lsb", {"text": "hello-lsb"}, None, engines)
    result = made["result"]
    marker = [f for f in result["raw_findings"] if f["finding_type"] == "lsb_test_marker"][0]
    assert marker["evidence"]["test_text"] == "hello-lsb"
    assert result["final_verdict"] == verdict.SUSPICIOUS and result["risk_severity"] == "Medium"
    assert made["mutation"].expected_label == "benign_mutation"


def test_every_mutation_records_parent_type_and_benign_label(session, engines):
    parent = _upload(session, engines)
    for kind in ("rgb", "lsb", "metadata", "trailing", "extension", "reencode"):
        made = mutation_manager.create_mutation(session, parent, kind, {}, None, engines)
        m = made["mutation"]
        assert m.parent_id == parent.id and m.child_id == made["child"].id and m.mutation_type == kind
        assert m.parameters is not None and m.expected_findings and m.created_at is not None
        assert made["result"]["final_verdict"] != verdict.MALWARE
        assert made["result"]["risk_severity"] != "Critical"
    labels = {row.class_label for row in session.query(DatasetLabel).all()}
    assert labels == {"benign_mutation"}
    assert session.query(Mutation).count() == 6
    edges = session.query(LineageEdge).filter(LineageEdge.source_id == parent.id).all()
    assert len(edges) == 6 and all(e.confidence == "confirmed" and e.relation_type == "mutation" for e in edges)


def test_extension_mismatch_mutation_is_detected_as_abnormal(session, engines):
    parent = _upload(session, engines)
    made = mutation_manager.create_mutation(session, parent, "extension", {}, None, engines)
    assert made["child"].sha256 == parent.sha256 and made["child"].original_name.endswith(".jpg")
    assert made["result"]["final_verdict"] == verdict.ABNORMAL


def test_trailing_and_jpeg_and_gif_mutations(session, engines):
    jpeg = _upload(session, engines, make_jpeg(), "p.jpg")
    made = mutation_manager.create_mutation(session, jpeg, "trailing", {"text": "tail"}, None, engines)
    finding = [f for f in made["result"]["raw_findings"] if f["finding_type"] == "trailing_data"][0]
    assert finding["evidence"]["known_test_marker"] is True
    assert mutation_manager.create_mutation(session, jpeg, "metadata", {}, None, engines)["result"][
        "final_verdict"] == verdict.SAFE
    gif = _upload(session, engines, make_gif(frames=5), "g.gif")
    for mode in ("reverse", "duration", "palette"):
        made = mutation_manager.create_mutation(session, gif, "gif", {"mode": mode}, None, engines)
        assert made["result"]["format"] == "GIF" and made["result"]["final_verdict"] == verdict.SAFE
    with pytest.raises(mutation_manager.MutationError):
        mutation_manager.create_mutation(session, jpeg, "gif", {}, None, engines)


def test_only_harmless_text_is_accepted():
    assert text_policy.validate_test_text("hello-test_1.0") == "hello-test_1.0"
    for bad in ("<script>alert(1)</script>", "a" * (config.MAX_TEST_TEXT_LENGTH + 1), "rm -rf /; echo",
                "\x90\x90\xcc", "powershell -enc AAAA=="):
        with pytest.raises(ValueError):
            text_policy.validate_test_text(bad)
    with pytest.raises(mutation_manager.MutationError):
        mutation_manager.build_mutation(make_png(), "PNG", "a.png", "payload", {})


def test_no_mutation_embeds_the_eicar_string():
    """Mutation Lab 코드에는 EICAR나 실행 페이로드를 이미지에 넣는 기능이 없다."""
    from pathlib import Path
    for path in (Path(config.BASE_DIR) / "mutation_lab").glob("*.py"):
        assert "EICAR" not in path.read_text(encoding="utf-8").upper()
