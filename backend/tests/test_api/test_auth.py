"""Tests for the login, account and password routes."""

from datetime import timedelta

from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.core.auth import create_access_token
from app.models.user import User

PREFIX = "/api/v1/auth"
PASSWORD = "testpass123"  # the test user's, shorter than today's minimum
NEW_PASSWORD = "a-new-password-of-length"


def login(client: TestClient, username: str = "testuser", password: str = PASSWORD):
    return client.post(f"{PREFIX}/login", json={"username": username, "password": password})


def bearer(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


class TestLogin:
    def test_correct_password_gives_a_token(self, client):
        response = login(client)

        assert response.status_code == 200
        token = response.json()["access_token"]
        assert client.get(f"{PREFIX}/me", headers=bearer(token)).json()["username"] == "testuser"

    def test_an_older_short_password_still_logs_in(self, client):
        assert len(PASSWORD) < 12
        assert login(client).status_code == 200

    def test_wrong_password_is_refused(self, client):
        response = login(client, password="wrong-password")

        assert response.status_code == 401
        assert response.json()["detail"] == "Invalid username or password"

    def test_unknown_user_gets_the_same_answer(self, client):
        response = login(client, username="nobody", password="wrong-password")

        assert response.status_code == 401
        assert response.json()["detail"] == "Invalid username or password"

    def test_inactive_user_is_refused(self, client, test_user, db_session):
        test_user.is_active = False
        db_session.commit()

        assert login(client).status_code == 401


class TestTokens:
    def test_missing_token_is_refused(self, client):
        assert client.get(f"{PREFIX}/me", headers={"Authorization": ""}).status_code == 401

    def test_expired_token_is_refused(self, client):
        token = create_access_token({"sub": "testuser"}, expires_delta=timedelta(seconds=-1))

        assert client.get(f"{PREFIX}/me", headers=bearer(token)).status_code == 401

    def test_token_for_a_removed_user_is_refused(self, client):
        token = create_access_token({"sub": "ghost"})

        assert client.get(f"{PREFIX}/me", headers=bearer(token)).status_code == 401


class TestRegister:
    def test_a_logged_in_user_can_add_a_user(self, client, db_session: Session):
        response = client.post(
            f"{PREFIX}/register", json={"username": "analyst", "password": NEW_PASSWORD}
        )

        assert response.status_code == 201
        assert db_session.query(User).filter(User.username == "analyst").count() == 1

    def test_short_passwords_are_refused(self, client):
        response = client.post(
            f"{PREFIX}/register", json={"username": "analyst", "password": "short-pw"}
        )

        assert response.status_code == 422

    def test_taken_usernames_are_refused(self, client):
        response = client.post(
            f"{PREFIX}/register", json={"username": "testuser", "password": NEW_PASSWORD}
        )

        assert response.status_code == 400

    def test_registering_needs_a_login(self, client):
        response = client.post(
            f"{PREFIX}/register",
            json={"username": "analyst", "password": NEW_PASSWORD},
            headers={"Authorization": ""},
        )

        assert response.status_code == 401


class TestPasswordChange:
    def change(self, client, current=PASSWORD, new=NEW_PASSWORD, headers=None):
        return client.patch(
            f"{PREFIX}/me/password",
            json={"current_password": current, "new_password": new},
            headers=headers,
        )

    def test_wrong_current_password_is_refused(self, client):
        assert self.change(client, current="not-my-password").status_code == 401

    def test_short_new_password_is_refused(self, client):
        assert self.change(client, new="short-pw").status_code == 422
