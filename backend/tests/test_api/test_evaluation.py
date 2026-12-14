"""Tests for the evaluation results endpoint."""

import json

from fastapi.testclient import TestClient


class TestEvaluationEndpoint:
    def test_returns_the_committed_results(self, client: TestClient):
        data = client.get("/api/v1/evaluation").json()

        assert set(data["engines"]) == {"original", "current"}
        assert data["totals"]["current"]["attacks"] == data["totals"]["original"]["attacks"]
        assert {"id", "name", "attacks", "original", "current"} <= set(data["by_technique"][0])

    def test_needs_a_login(self, client: TestClient):
        client.headers.pop("Authorization")

        assert client.get("/api/v1/evaluation").status_code == 401

    def test_missing_results_say_how_to_make_them(self, client: TestClient, monkeypatch):
        monkeypatch.setattr(
            "app.api.routes.evaluation.read_summary",
            lambda: None,
        )

        response = client.get("/api/v1/evaluation")

        assert response.status_code == 404
        assert "evaluation-summary" in response.json()["detail"]

    def test_corrupt_results_are_a_server_error(self, client: TestClient, monkeypatch, tmp_path):
        bad = tmp_path / "results.json"
        bad.write_text("{not json", encoding="utf-8")
        from app.evaluation import summary

        monkeypatch.setattr(
            "app.api.routes.evaluation.read_summary", lambda: summary.read_summary(bad)
        )

        assert client.get("/api/v1/evaluation").status_code == 500


def test_results_file_is_valid_json():
    from app.evaluation.summary import RESULTS_PATH

    assert json.loads(RESULTS_PATH.read_text(encoding="utf-8"))["totals"]
