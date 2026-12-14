import pytest
from fastapi.testclient import TestClient

SIG_PAYLOAD = {
    "name": "SQL Injection Test",
    "description": "Detects SQL injection attempts",
    "protocol": "tcp",
    "dest_port": "80,443",
    "pattern": r"(?i)(select|union|insert|drop|delete).*from",
    "severity": "critical",
    "category": "web-attack",
}


class TestListSignatures:
    def test_empty_list(self, client: TestClient):
        resp = client.get("/api/v1/signatures")
        assert resp.status_code == 200
        data = resp.json()
        assert data["total"] == 0
        assert data["signatures"] == []

    def test_with_signatures(self, client: TestClient, sample_signatures):
        resp = client.get("/api/v1/signatures")
        assert resp.status_code == 200
        data = resp.json()
        assert data["total"] == 3
        assert len(data["signatures"]) == 3

    def test_filter_by_enabled(self, client: TestClient, sample_signatures):
        resp = client.get("/api/v1/signatures?enabled=true")
        assert resp.status_code == 200
        assert resp.json()["total"] == 2

        resp = client.get("/api/v1/signatures?enabled=false")
        assert resp.status_code == 200
        assert resp.json()["total"] == 1

    def test_filter_by_severity(self, client: TestClient, sample_signatures):
        resp = client.get("/api/v1/signatures?severity=low")
        assert resp.status_code == 200
        assert resp.json()["total"] == 1

    def test_filter_by_category(self, client: TestClient, sample_signatures):
        resp = client.get("/api/v1/signatures?category=reconnaissance")
        assert resp.status_code == 200
        assert resp.json()["total"] == 1

    def test_search(self, client: TestClient, sample_signatures):
        resp = client.get("/api/v1/signatures?search=brute")
        assert resp.status_code == 200
        assert resp.json()["total"] == 1

    def test_pagination(self, client: TestClient, sample_signatures):
        resp = client.get("/api/v1/signatures?page=1&page_size=2")
        assert resp.status_code == 200
        data = resp.json()
        assert data["total"] == 3
        assert len(data["signatures"]) == 2
        assert data["page"] == 1
        assert data["page_size"] == 2


class TestGetCategories:
    def test_empty(self, client: TestClient):
        resp = client.get("/api/v1/signatures/categories")
        assert resp.status_code == 200
        assert resp.json()["categories"] == []

    def test_with_categories(self, client: TestClient, sample_signatures):
        resp = client.get("/api/v1/signatures/categories")
        assert resp.status_code == 200
        cats = resp.json()["categories"]
        assert "brute-force" in cats
        assert "reconnaissance" in cats
        assert "test" in cats


class TestGetSignature:
    def test_found(self, client: TestClient, sample_signature):
        resp = client.get(f"/api/v1/signatures/{sample_signature.id}")
        assert resp.status_code == 200
        data = resp.json()
        assert data["name"] == "Test SQL Injection"
        assert data["severity"] == "critical"

    def test_not_found(self, client: TestClient):
        resp = client.get("/api/v1/signatures/999")
        assert resp.status_code == 404


class TestCreateSignature:
    def test_create(self, client: TestClient):
        resp = client.post("/api/v1/signatures", json=SIG_PAYLOAD)
        assert resp.status_code == 201
        data = resp.json()
        assert data["name"] == SIG_PAYLOAD["name"]
        assert data["severity"] == "critical"
        assert data["enabled"] is True
        assert data["id"] is not None

    def test_duplicate_name(self, client: TestClient, sample_signature):
        resp = client.post("/api/v1/signatures", json=SIG_PAYLOAD)
        assert resp.status_code == 201

        resp = client.post("/api/v1/signatures", json=SIG_PAYLOAD)
        assert resp.status_code == 400
        assert "already exists" in resp.json()["detail"].lower()

    def test_invalid_regex(self, client: TestClient):
        payload = SIG_PAYLOAD.copy()
        payload["name"] = "Bad Regex"
        payload["pattern"] = r"[invalid"
        resp = client.post("/api/v1/signatures", json=payload)
        assert resp.status_code == 422


class TestUpdateSignature:
    def test_update(self, client: TestClient, sample_signature):
        resp = client.put(
            f"/api/v1/signatures/{sample_signature.id}",
            json={"description": "Updated description"},
        )
        assert resp.status_code == 200
        assert resp.json()["description"] == "Updated description"

    def test_update_not_found(self, client: TestClient):
        resp = client.put("/api/v1/signatures/999", json={"name": "New Name"})
        assert resp.status_code == 404


class TestDeleteSignature:
    def test_delete(self, client: TestClient, sample_signature):
        resp = client.delete(f"/api/v1/signatures/{sample_signature.id}")
        assert resp.status_code == 204

        resp = client.get(f"/api/v1/signatures/{sample_signature.id}")
        assert resp.status_code == 404

    def test_delete_not_found(self, client: TestClient):
        resp = client.delete("/api/v1/signatures/999")
        assert resp.status_code == 404


class TestToggleSignature:
    def test_toggle(self, client: TestClient, sample_signature):
        assert sample_signature.enabled is True

        resp = client.post(f"/api/v1/signatures/{sample_signature.id}/toggle")
        assert resp.status_code == 200
        assert resp.json()["enabled"] is False

        resp = client.post(f"/api/v1/signatures/{sample_signature.id}/toggle")
        assert resp.status_code == 200
        assert resp.json()["enabled"] is True

    def test_toggle_not_found(self, client: TestClient):
        resp = client.post("/api/v1/signatures/999/toggle")
        assert resp.status_code == 404


@pytest.fixture
def behaviour_signature(db_session):
    from app.core.enums import ProtocolType, SeverityLevel
    from app.models.signature import KIND_BEHAVIOUR, Signature

    sig = Signature(
        name="Port scan",
        protocol=ProtocolType.TCP,
        severity=SeverityLevel.MEDIUM,
        enabled=True,
        kind=KIND_BEHAVIOUR,
        params={"min_ports": 15},
    )
    db_session.add(sig)
    db_session.commit()
    return sig


class TestBehaviourDetectorRows:
    def test_listed_with_kind_and_params(self, client, behaviour_signature):
        resp = client.get(f"/api/v1/signatures/{behaviour_signature.id}")

        assert resp.status_code == 200
        assert resp.json()["kind"] == "behaviour"
        assert resp.json()["params"] == {"min_ports": 15}

    def test_content_rules_report_content_kind(self, client, sample_signature):
        resp = client.get(f"/api/v1/signatures/{sample_signature.id}")

        assert resp.json()["kind"] == "content"
        assert resp.json()["params"] is None

    def test_can_be_switched_off_by_update(self, client, behaviour_signature):
        resp = client.put(f"/api/v1/signatures/{behaviour_signature.id}", json={"enabled": False})

        assert resp.status_code == 200
        assert resp.json()["enabled"] is False

    def test_can_be_toggled(self, client, behaviour_signature):
        resp = client.post(f"/api/v1/signatures/{behaviour_signature.id}/toggle")

        assert resp.status_code == 200
        assert resp.json()["enabled"] is False

    @pytest.mark.parametrize(
        "change", [{"name": "Renamed"}, {"pattern": "x"}, {"severity": "low", "enabled": True}]
    )
    def test_other_changes_are_refused(self, client, behaviour_signature, change):
        resp = client.put(f"/api/v1/signatures/{behaviour_signature.id}", json=change)

        assert resp.status_code == 409
        assert "behaviour detector" in resp.json()["detail"]

    def test_cannot_be_deleted(self, client, behaviour_signature, db_session):
        resp = client.delete(f"/api/v1/signatures/{behaviour_signature.id}")

        assert resp.status_code == 409
        assert db_session.get(type(behaviour_signature), behaviour_signature.id) is not None


class TestTcpFlagsValidation:
    def make(self, client, tcp_flags):
        return client.post(
            "/api/v1/signatures",
            json={"name": f"Flags {tcp_flags!r}", "protocol": "tcp", "tcp_flags": tcp_flags},
        )

    @pytest.mark.parametrize("flags", ["S", "SA", "S+", "FPU", "", "  S  "])
    def test_valid_settings_are_accepted(self, client, flags):
        resp = self.make(client, flags)

        assert resp.status_code == 201
        assert resp.json()["tcp_flags"] == flags.strip()

    @pytest.mark.parametrize("flags", ["X", "s", "+", "S++", "S+A", "SYN"])
    def test_invalid_settings_are_rejected(self, client, flags):
        resp = self.make(client, flags)

        assert resp.status_code == 422
        assert "tcp_flags" in resp.text

    def test_update_is_validated_too(self, client, sample_signature):
        resp = client.put(f"/api/v1/signatures/{sample_signature.id}", json={"tcp_flags": "Q"})

        assert resp.status_code == 422


class TestAppliesToValidation:
    def test_http_request_is_accepted(self, client):
        resp = client.post(
            "/api/v1/signatures",
            json={"name": "Web rule", "protocol": "tcp", "applies_to": "http_request"},
        )

        assert resp.status_code == 201
        assert resp.json()["applies_to"] == "http_request"

    def test_other_values_are_rejected(self, client):
        resp = client.post(
            "/api/v1/signatures",
            json={"name": "Odd rule", "protocol": "tcp", "applies_to": "smtp"},
        )

        assert resp.status_code == 422


class TestAttckIdsValidation:
    def test_valid_ids_are_accepted(self, client):
        resp = client.post(
            "/api/v1/signatures",
            json={"name": "Tagged", "protocol": "tcp", "attck_ids": ["T1190", "T1059.004"]},
        )

        assert resp.status_code == 201
        assert resp.json()["attck_ids"] == ["T1190", "T1059.004"]

    @pytest.mark.parametrize("bad", ["1190", "T119", "T1190.1", "t1190", "T1190; DROP"])
    def test_malformed_ids_are_rejected(self, client, bad):
        resp = client.post(
            "/api/v1/signatures", json={"name": "Bad tag", "protocol": "tcp", "attck_ids": [bad]}
        )

        assert resp.status_code == 422
