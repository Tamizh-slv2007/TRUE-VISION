import pytest
from sqlalchemy.exc import IntegrityError
from app import db
from app.models import Asset, Finding, RemediationNote

def test_asset_unique_ip_mac_constraint(app):
    with app.app_context():
        a1 = Asset(ip_address="192.168.1.50", mac_address="AA:BB:CC:DD:EE:01", status="up", source="Manual")
        db.session.add(a1)
        db.session.commit()

        a2 = Asset(ip_address="192.168.1.50", mac_address="AA:BB:CC:DD:EE:01", status="up", source="Manual")
        db.session.add(a2)
        with pytest.raises(IntegrityError):
            db.session.commit()
        db.session.rollback()

def test_finding_and_remediation_note_relationship(app):
    with app.app_context():
        finding = Finding(
            asset_id=None,
            host_identifier="unresolved-host.local",
            port=443,
            service="https",
            title="Test Observation",
            severity="Low",
            reference_id="DEMO-REF-999",
            source_report="manual_test.xml",
            status_state="Reviewing"
        )
        db.session.add(finding)
        db.session.flush()

        note = RemediationNote(finding_id=finding.id, author="admin", content="Investigating certificate chain.")
        db.session.add(note)
        db.session.commit()

        fetched = db.session.get(Finding, finding.id)
        assert fetched is not None
        assert len(fetched.notes) == 1
        assert fetched.notes[0].content == "Investigating certificate chain."
