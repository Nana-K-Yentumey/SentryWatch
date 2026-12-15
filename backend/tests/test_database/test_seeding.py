"""Tests for seeding the behaviour detector rows."""

from sqlalchemy.orm import Session

from app.core.enums import ProtocolType, SeverityLevel
from app.database.init_db import sync_behaviour_detectors
from app.models.signature import KIND_BEHAVIOUR, Signature


def behaviour_rows(db: Session) -> dict[str, Signature]:
    rows = db.query(Signature).filter(Signature.kind == KIND_BEHAVIOUR).all()
    return {row.name: row for row in rows}


class TestSyncBehaviourDetectors:
    def test_adds_one_row_per_detector(self, db_session: Session):
        added = sync_behaviour_detectors(db_session)

        rows = behaviour_rows(db_session)
        assert added == 3
        assert set(rows) == {"Port scan", "Host sweep", "Brute force"}
        brute = rows["Brute force"]
        assert brute.enabled is True
        assert brute.severity == SeverityLevel.HIGH
        assert brute.params["min_connections"] == 10
        assert brute.params["ports"] == [21, 22, 23, 3389]
        assert "T1110.001" in brute.reference

    def test_running_again_adds_nothing(self, db_session: Session):
        sync_behaviour_detectors(db_session)

        assert sync_behaviour_detectors(db_session) == 0
        assert len(behaviour_rows(db_session)) == 3

    def test_keeps_a_detector_switched_off(self, db_session: Session):
        sync_behaviour_detectors(db_session)
        behaviour_rows(db_session)["Port scan"].enabled = False
        db_session.flush()

        sync_behaviour_detectors(db_session)

        assert behaviour_rows(db_session)["Port scan"].enabled is False

    def test_refreshes_an_outdated_row_but_keeps_it_switched_off(self, db_session: Session):
        sync_behaviour_detectors(db_session)
        outdated = behaviour_rows(db_session)["Brute force"]
        outdated.description = "An older description"
        outdated.params = {"old_threshold": 1}
        outdated.enabled = False
        db_session.flush()

        added = sync_behaviour_detectors(db_session)

        refreshed = behaviour_rows(db_session)["Brute force"]
        assert added == 0
        assert refreshed.description != "An older description"
        assert "old_threshold" not in refreshed.params
        assert refreshed.enabled is False

    def test_leaves_a_content_rule_with_the_same_name_alone(self, db_session: Session):
        db_session.add(
            Signature(
                name="Port scan",
                protocol=ProtocolType.TCP,
                severity=SeverityLevel.LOW,
                enabled=True,
            )
        )
        db_session.flush()

        added = sync_behaviour_detectors(db_session)

        assert added == 2
        assert (
            db_session.query(Signature).filter(Signature.name == "Port scan").one().kind
            == "content"
        )
