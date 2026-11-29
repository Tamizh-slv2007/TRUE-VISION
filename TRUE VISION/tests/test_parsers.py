from pathlib import Path
from app.services.parser import parse_and_store_report
from app.models import Asset, PortObservation, Finding, ImportReport

def test_valid_angry_ip_csv_import(app):
    sample_csv = Path(app.config["SAMPLE_FOLDER"]) / "sample_angry_ip.csv"
    with app.app_context():
        ok, msg = parse_and_store_report(str(sample_csv), "sample_angry_ip.csv", "angry_ip")
        assert ok is True
        assert Asset.query.count() == 4
        gw = Asset.query.filter_by(ip_address="192.168.10.1").first()
        assert gw is not None
        assert gw.hostname == "demo-gateway.local"
        assert len(gw.ports) == 3

def test_valid_nmap_xml_import(app):
    sample_xml = Path(app.config["SAMPLE_FOLDER"]) / "sample_nmap.xml"
    with app.app_context():
        ok, msg = parse_and_store_report(str(sample_xml), "sample_nmap.xml", "nmap_xml")
        assert ok is True
        assert Asset.query.count() == 2
        fs = Asset.query.filter_by(ip_address="192.168.10.25").first()
        assert fs is not None
        assert len(fs.ports) == 2

def test_valid_openvas_xml_import(app):
    sample_ov = Path(app.config["SAMPLE_FOLDER"]) / "sample_openvas.xml"
    with app.app_context():
        ok, msg = parse_and_store_report(str(sample_ov), "sample_openvas.xml", "openvas_xml")
        assert ok is True
        findings = Finding.query.all()
        assert len(findings) == 3
        refs = {f.reference_id for f in findings}
        assert "DEMO-REF-001" in refs
        assert "DEMO-REF-002" in refs

def test_failed_import_preserves_existing_records(app, tmp_path):
    sample_csv = Path(app.config["SAMPLE_FOLDER"]) / "sample_angry_ip.csv"
    corrupt_xml = tmp_path / "corrupt.xml"
    corrupt_xml.write_text("<nmaprun><host><unclosed_tag></nmaprun>", encoding="utf-8")

    with app.app_context():
        ok1, _ = parse_and_store_report(str(sample_csv), "sample_angry_ip.csv", "angry_ip")
        assert ok1 is True
        initial_assets = Asset.query.count()
        assert initial_assets == 4

        ok2, err_msg = parse_and_store_report(str(corrupt_xml), "corrupt.xml", "nmap_xml")
        assert ok2 is False
        assert Asset.query.count() == initial_assets

        failed_rep = ImportReport.query.filter_by(filename="corrupt.xml").first()
        assert failed_rep is not None
        assert failed_rep.status == "Failed"
        assert failed_rep.error_message != ""
