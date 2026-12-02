"""함정 테스트 6, 7, 9, 11: RGB 변화, LSB 통계, 메타데이터 변경, pHash 유사."""
import io

from dna import dna_comparator
from mutation_lab import metadata_mutation, rgb_mutation
from scanner import pipeline, verdict
from tests.conftest import make_png

NOT_MALWARE = (verdict.SAFE, verdict.SUSPICIOUS)


def test_small_rgb_change_changes_sha256_but_is_not_malware(engines):
    original = make_png()
    changed, _ = rgb_mutation.mutate(original, "PNG", count=4, delta=3, seed=1)
    a = pipeline.analyze_bytes(original, "a.png", None, None, engines)
    b = pipeline.analyze_bytes(changed, "b.png", None, None, engines)
    comparison = dna_comparator.compare(a["dna"], b["dna"])
    assert comparison["binary_identical"] is False
    assert b["final_verdict"] == verdict.SAFE and b["risk_severity"] == "Info"


def test_lsb_ratio_alone_never_yields_malware(engines):
    from PIL import Image
    import random
    rng = random.Random(7)
    noisy = Image.new("RGB", (96, 96))
    noisy.putdata([(rng.randrange(256), rng.randrange(256), rng.randrange(256)) for _ in range(96 * 96)])
    buf = io.BytesIO()
    noisy.save(buf, "PNG")
    for sensitivity in ("LOW", "MEDIUM", "HIGH"):
        for data in (buf.getvalue(), make_png()):
            result = pipeline.analyze_bytes(data, "a.png", None, sensitivity, engines)
            assert result["final_verdict"] in NOT_MALWARE
            assert result["risk_severity"] not in ("Critical", "High")
            assert "lsb" in result["dna"]["color"]


def test_metadata_change_is_reported_but_not_a_verdict(engines):
    original = make_png()
    added, _ = metadata_mutation.mutate(original, "PNG", "add", "hello")
    a = pipeline.analyze_bytes(original, "a.png", None, None, engines)
    b = pipeline.analyze_bytes(added, "b.png", None, None, engines)
    comparison = dna_comparator.compare(a["dna"], b["dna"])
    assert comparison["metadata_changed"]["changed"] is True
    assert "Comment" in comparison["metadata_changed"]["added_keys"]
    assert b["final_verdict"] == verdict.SAFE
    stripped, _ = metadata_mutation.mutate(added, "PNG", "strip")
    c = pipeline.analyze_bytes(stripped, "c.png", None, None, engines)
    assert dna_comparator.compare(b["dna"], c["dna"])["metadata_changed"]["changed"] is True
    assert c["final_verdict"] == verdict.SAFE


def test_similar_phash_is_only_a_candidate(engines):
    original = make_png()
    changed, _ = rgb_mutation.mutate(original, "PNG", count=2, delta=2, seed=3)
    a = pipeline.analyze_bytes(original, "a.png", None, None, engines)
    b = pipeline.analyze_bytes(changed, "b.png", None, None, engines)
    comparison = dna_comparator.compare(a["dna"], b["dna"])
    assert comparison["similar_candidate"] is True and comparison["binary_identical"] is False
    assert any("확정하지 않는다" in note for note in comparison["notes"])


def test_hamming_distance():
    assert dna_comparator.hamming_hex("ff00", "ff01") == 1
    assert dna_comparator.hamming_hex("ff00", None) is None
