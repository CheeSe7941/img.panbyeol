"""보안 단계별 허용 정책, 업로드 내역 검색·삭제."""
import io
import re

import pytest

import config
from mutation_lab import metadata_mutation, trailing_data_test
from scanner import admission, pipeline, verdict
from tests.conftest import clean_engine, detecting_engine, failing_engine, make_jpeg, make_png
from upload import upload_manager

LEVELS = ["LOW", "MEDIUM", "HIGH", "IMPOSSIBLE"]


def _allowed(data, name, engines, expect):
    got = [admission.decide(pipeline.analyze_bytes(data, name, None, lv, engines))["allowed"] for lv in LEVELS]
    assert got == expect, (name, got)


def test_levels_get_stricter_step_by_step(engines):
    clean = make_png()
    _allowed(clean, "ok.png", engines, [True, True, True, True])
    _allowed(make_jpeg(), "disguised.png", engines, [True, False, False, False])            # 형식 위장
    _allowed(trailing_data_test.append(clean, "t")[0], "tail.png", engines, [True, True, False, False])
    _allowed(clean, "hold.png", [failing_engine("clamav"), clean_engine("yara")], [True, True, False, False])
    _allowed(metadata_mutation.mutate(clean, "PNG", "add", "note")[0], "meta.png", engines,
             [True, True, True, False])                                                      # 메타데이터 포함


def test_every_level_blocks_malware_and_non_images_and_is_monotonic(engines):
    bad_engines = [detecting_engine("clamav"), clean_engine("yara")]
    _allowed(make_png(), "m.png", bad_engines, [False] * 4)
    _allowed(b"MZ" + b"\x00" * 64, "a.exe", engines, [False] * 4)
    blocked = [admission.blocked_items(lv) for lv in LEVELS]
    assert all(a <= b for a, b in zip(blocked, blocked[1:]))            # 높은 단계는 낮은 단계의 차단을 모두 포함
    assert blocked[0] == {"malware", "unsupported"}
    assert blocked[3] == {key for key, _ in admission.POLICY_ITEMS}


def test_low_level_does_not_skip_required_checks():
    result = pipeline.analyze_bytes(make_png(), "a.png", None, "LOW", [detecting_engine("clamav"),
                                                                       clean_engine("yara")])
    assert result["final_verdict"] == verdict.MALWARE and not admission.decide(result)["allowed"]
    held = pipeline.analyze_bytes(make_png(), "a.png", None, "LOW", [failing_engine("clamav"),
                                                                     clean_engine("yara")])
    assert held["final_verdict"] == verdict.HOLD                          # 허용은 되지만 '안전'이 되지는 않는다


def test_blocked_upload_is_not_stored_but_is_recorded(session, engines):
    out = upload_manager.process_batch(session, [("fake.png", "image/png", make_jpeg())], "HIGH", engines)[0]
    assert out["result"]["admission"]["allowed"] is False and out["result"]["admission"]["stored"] is False
    assert out["upload"].location == "rejected" and upload_manager.stored_path(out["upload"]) is None
    assert not list(config.resolve_path(config.UPLOAD_DIR).glob("*"))
    assert out["scan"].detail["admission"]["reasons"]
    kept = upload_manager.process_batch(session, [("fake2.png", "image/png", make_jpeg(40, 40))], "LOW", engines)[0]
    assert kept["result"]["admission"]["allowed"] and upload_manager.stored_path(kept["upload"]) is not None


def test_search_and_delete_history(session, engines):
    from database import repository
    from database.models import Scan
    files = [("red_cat.png", None, make_png(20, 20)), ("blue_dog.png", None, make_png(24, 24)),
             ("100%_real.jpg", None, make_jpeg())]
    outs = upload_manager.process_batch(session, files, None, engines)
    names = lambda **kw: [u.original_name for u, _ in repository.search_uploads(session, **kw)]
    assert names(query="cat") == ["red_cat.png"]
    assert names(query="%") == ["100%_real.jpg"]                           # LIKE 와일드카드는 문자 그대로
    assert names(query="' OR 1=1 --") == []
    assert names(query=outs[1]["upload"].sha256[:10]) == ["blue_dog.png"]
    assert names(query=f"#{outs[0]['upload'].id}") == ["red_cat.png"]
    assert names(fmt="JPEG") == ["100%_real.jpg"] and len(names(verdict_name=verdict.SAFE)) == 3

    target = outs[0]["upload"]
    path = upload_manager.stored_path(target)
    report = config.resolve_path(config.REPORT_DIR) / f"scan_{outs[0]['scan'].id}.json"
    assert path.is_file() and report.is_file()
    upload_manager.purge(session, target)
    session.commit()
    assert not path.exists() and not report.exists()
    assert names() == ["100%_real.jpg", "blue_dog.png"] and session.query(Scan).count() == 2


@pytest.fixture
def client(session, monkeypatch):
    from fastapi.testclient import TestClient
    import main
    monkeypatch.setattr(pipeline, "default_engines", lambda: [clean_engine("clamav"), clean_engine("yara")])
    with TestClient(main.app) as c:
        yield c


def test_web_four_levels_search_and_admin_only_delete(client, monkeypatch):
    html = client.get("/").text
    for level in LEVELS:
        assert f'value="{level}"' in html
    token = re.search(r'name="csrf_token" value="([^"]+)"', html).group(1)
    post = lambda level, name, body: client.post(
        "/scan", data={"csrf_token": token, "scan_sensitivity": level},
        files=[("files", (name, io.BytesIO(body), "image/png"))]).text
    assert "업로드 허용" in post("IMPOSSIBLE", "clean.png", make_png())
    assert "업로드 차단" in post("IMPOSSIBLE", "meta.png", metadata_mutation.mutate(make_png(30, 30), "PNG", "add", "x")[0])
    listing = client.get("/uploads", params={"q": "clean"}).text
    assert "clean.png" in listing and "meta.png" not in listing

    data = {"csrf_token": token, "only": "1"}
    monkeypatch.setattr(config, "ADMIN_PASSWORD", "test-only-password")
    assert client.post("/admin/uploads/delete", data=data).status_code == 401          # 인증 없이는 삭제 불가
    assert client.post("/admin/uploads/delete", data={"only": "1"}, auth=("admin", "test-only-password")).status_code == 403
    done = client.post("/admin/uploads/delete", data=data, auth=("admin", "test-only-password"))
    assert done.status_code == 200 and "1건을 삭제" in done.text and "clean.png" not in client.get("/uploads").text


def test_sample_page_scans_only_registered_files(client):
    page = client.get("/samples")
    if "예시 파일이 없습니다" in page.text:
        pytest.skip("samples/ 가 생성되지 않음 (python -m tools.make_samples)")
    assert "실제 악성코드가 아닙니다" in page.text
    token = re.search(r'name="csrf_token" value="([^"]+)"', page.text).group(1)
    ok = client.post("/samples/scan", data={"csrf_token": token, "name": "test_cases/dot/dot_03_extension.jpg",
                                            "scan_sensitivity": "MEDIUM"})
    assert ok.status_code == 200 and "비정상" in ok.text and "업로드 차단" in ok.text
    for bad in ("../.env", "/etc/passwd", "normal/dot/../../../.env"):
        assert client.post("/samples/scan", data={"csrf_token": token, "name": bad}).status_code == 404
        assert client.get("/samples/file", params={"name": bad}).status_code == 404
    assert client.get("/samples/file", params={"name": "engine_test/eicar_test.txt"}).status_code == 404
