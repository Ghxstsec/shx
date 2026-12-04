from __future__ import annotations

from fastapi.testclient import TestClient

from shx.api import create_app
from shx.config import Settings


def make_client(tmp_path, monkeypatch) -> TestClient:
    monkeypatch.setenv("SHX_HOME", str(tmp_path))
    settings = Settings(token="test-token", host="127.0.0.1", port=7777)
    return TestClient(create_app(settings))


def test_api_rejects_missing_token(tmp_path, monkeypatch):
    with make_client(tmp_path, monkeypatch) as client:
        assert client.get("/api/sessions").status_code == 401
        assert client.get("/api/health").status_code == 401


def test_api_accepts_bearer_token(tmp_path, monkeypatch):
    with make_client(tmp_path, monkeypatch) as client:
        response = client.get(
            "/api/sessions", headers={"Authorization": "Bearer test-token"}
        )
        assert response.status_code == 200
        assert response.json() == []


def test_api_accepts_query_token(tmp_path, monkeypatch):
    with make_client(tmp_path, monkeypatch) as client:
        response = client.get("/api/sessions", params={"token": "test-token"})
        assert response.status_code == 200


def test_web_assets_are_served(tmp_path, monkeypatch):
    with make_client(tmp_path, monkeypatch) as client:
        assert client.get("/").status_code == 200
        assert client.get("/static/app.js").status_code == 200
        assert client.get("/static/style.css").status_code == 200


def test_unknown_session_returns_404(tmp_path, monkeypatch):
    with make_client(tmp_path, monkeypatch) as client:
        response = client.get(
            "/api/sessions/nope", headers={"Authorization": "Bearer test-token"}
        )
        assert response.status_code == 404


def test_api_stats_reports_memory_limits(tmp_path, monkeypatch):
    with make_client(tmp_path, monkeypatch) as client:
        response = client.get(
            "/api/stats", headers={"Authorization": "Bearer test-token"}
        )
        assert response.status_code == 200
        body = response.json()
        assert body["sessions"] == 0
        assert body["bus_bytes"] == 0
        assert body["limits"]["max_events"] > 0
        assert body["limits"]["max_bytes"] > 0


def test_daemon_file_is_written_and_removed(tmp_path, monkeypatch):
    monkeypatch.setenv("SHX_HOME", str(tmp_path))
    with make_client(tmp_path, monkeypatch) as client:
        assert (tmp_path / "daemon.json").exists()
        client.get("/api/sessions", headers={"Authorization": "Bearer test-token"})
    assert not (tmp_path / "daemon.json").exists()


def test_api_arsenal_lists_and_filters_by_category(tmp_path, monkeypatch):
    with make_client(tmp_path, monkeypatch) as client:
        response = client.get(
            "/api/arsenal", headers={"Authorization": "Bearer test-token"}
        )
        assert response.status_code == 200
        tools = response.json()
        assert len(tools) > 0
        sample = tools[0]
        for field in ("present", "category", "output_file", "pinned"):
            assert field in sample

        docker_resp = client.get(
            "/api/arsenal",
            params={"category": "docker"},
            headers={"Authorization": "Bearer test-token"},
        )
        assert docker_resp.status_code == 200
        docker_tools = docker_resp.json()
        assert len(docker_tools) > 0
        assert all(t["category"] == "docker" for t in docker_tools)
