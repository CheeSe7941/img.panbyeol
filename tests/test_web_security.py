"""함정 테스트 1, 24, 27: 웹 화면의 민감도 선택, CSRF, XSS, SQL 바인딩, 관리자 인증."""
import io
import re

import pytest

import config
from tests.conftest import clean_engine, make_png


@pytest.fixture
def client(session, monkeypatch):
    from fastapi.testclient import TestClient
    from scanner import pipeline
    import main
    monkeypatch.setattr(pipeline, "default_engines", lambda: [clean_engine("clamav"), clean_engine("yara")])
    with TestClient(main.app) as c:
        yield c


def _token(client) -> str:
    return re.search(r'name="csrf_token" value="([^"]+)"', client.get("/").text).group(1)


def _post_scan(client, files, **data):
    return client.post("/scan", data={"csrf_token": _token(client), **data},
                       files=[("files", (name, io.BytesIO(body), "image/png")) for name, body in files])


def test_sensitivity_control_defaults_to_medium_with_high_warning(client):
    html = client.get("/").text
    for level in ("LOW", "MEDIUM", "HIGH"):
        assert f'value="{level}"' in html
    assert re.search(r'value="MEDIUM"\s+checked', html)
    assert "오탐 가능성" in html


def test_scan_without_sensitivity_uses_medium_and_invalid_value_is_rejected(client):
    assert "민감도 MEDIUM" in _post_scan(client, [("a.png", make_png())]).text
    bad = _post_scan(client, [("a.png", make_png())], scan_sensitivity="EXTREME")
    assert bad.status_code == 422 and bad.json()["allowed"] == ["HIGH", "IMPOSSIBLE", "LOW", "MEDIUM"]


def test_eleven_files_rejected_ten_accepted(client):
    files = [(f"f{i}.png", make_png(16 + i, 16)) for i in range(11)]
    assert _post_scan(client, files).status_code == 400
    assert _post_scan(client, files[:10]).status_code == 200


def test_state_changing_requests_need_csrf_token(client):
    files = [("files", ("a.png", io.BytesIO(make_png()), "image/png"))]
    assert client.post("/scan", files=files).status_code == 403
    client.get("/")
    assert client.post("/scan", data={"csrf_token": "forged.token"}, files=files).status_code == 403
    assert client.post("/uploads/1/rescan", data={}).status_code == 403


def test_filename_and_metadata_are_html_escaped(client):
    from mutation_lab import metadata_mutation
    from PIL import Image
    from PIL.PngImagePlugin import PngInfo
    info = PngInfo()
    info.add_text("Comment", "<script>alert('meta')</script>")
    buf = io.BytesIO()
    Image.new("RGB", (16, 16), (1, 2, 3)).save(buf, "PNG", pnginfo=info)
    page = _post_scan(client, [("<img src=x onerror=alert(1)>.png", buf.getvalue())]).text
    assert "<img src=x" not in page and "&lt;img src=x" in page
    report = client.get(re.search(r'href="(/scans/\d+)"', page).group(1)).text
    assert "<script>alert" not in report and "&lt;script&gt;alert" in report
    assert "script-src 'self'" in client.get("/").headers["content-security-policy"]


def test_sql_metacharacters_in_filename_are_stored_as_plain_data(client, session):
    from database import repository
    name = "x'); DROP TABLE uploads;--.png"
    assert _post_scan(client, [(name, make_png())]).status_code == 200
    rows = repository.list_uploads(session)
    assert len(rows) == 1 and rows[0].original_name == name


def test_admin_actions_require_authentication(client, monkeypatch):
    _post_scan(client, [("a.png", make_png())])
    data = {"csrf_token": _token(client)}
    monkeypatch.setattr(config, "ADMIN_PASSWORD", "")
    assert client.post("/admin/uploads/1/delete", data=data).status_code == 503
    monkeypatch.setattr(config, "ADMIN_PASSWORD", "test-only-password")
    assert client.post("/admin/uploads/1/delete", data=data).status_code == 401
    assert client.post("/admin/uploads/1/delete", data=data, auth=("admin", "wrong")).status_code == 401
    assert client.post("/admin/uploads/1/delete", data=data,
                       auth=("admin", "test-only-password")).status_code == 200


def test_uploaded_originals_are_not_publicly_served(client):
    _post_scan(client, [("a.png", make_png())])
    for path in ("/storage/uploads/", "/static/../storage/uploads/", "/uploads/1/original"):
        assert client.get(path).status_code == 404
    assert client.get("/uploads/1/preview.png").headers["content-type"] == "image/png"
