import csv
import io
import re
import xml.etree.ElementTree as ET
from datetime import datetime
from pathlib import Path
from app import db
from app.models import Asset, PortObservation, Finding, ImportReport, ActivityLog

ALLOWED_EXTENSIONS = {'.csv', '.xml'}

def parse_and_store_report(file_path: str, filename: str, source_type: str):
    """
    Validates and parses an uploaded report atomically.
    On failure: rolls back any partial Asset/Port/Finding additions, preserves existing records,
    and commits an ImportReport audit record with status='Failed'.
    """
    path_obj = Path(file_path)
    ext = path_obj.suffix.lower()
    if ext not in ALLOWED_EXTENSIONS:
        return _record_failed_import(filename, source_type, f"Unsupported file extension '{ext}'. Only .csv and .xml are permitted.")

    if not path_obj.exists() or path_obj.stat().st_size == 0:
        return _record_failed_import(filename, source_type, "File does not exist or is empty.")

    try:
        if source_type == 'angry_ip':
            if ext != '.csv':
                raise ValueError("Angry IP Scanner reports must use the .csv extension.")
            count = _parse_angry_ip_csv(path_obj, filename)
        elif source_type == 'nmap_xml':
            if ext != '.xml':
                raise ValueError("Nmap reports must use the .xml extension.")
            count = _parse_nmap_xml(path_obj, filename)
        elif source_type == 'openvas_xml':
            if ext != '.xml':
                raise ValueError("Greenbone/OpenVAS reports must use the .xml extension.")
            count = _parse_openvas_xml(path_obj, filename)
        else:
            raise ValueError(f"Unsupported report source type: {source_type}")

        report = ImportReport(filename=filename, source_type=source_type, status='Success', error_message='')
        db.session.add(report)
        log = ActivityLog(
            action=f"Report Import ({source_type})",
            details=f"Successfully imported '{filename}' ({count} records processed)."
        )
        db.session.add(log)
        db.session.commit()
        return True, f"Successfully imported '{filename}' ({count} records processed)."

    except Exception as exc:
        db.session.rollback()
        return _record_failed_import(filename, source_type, str(exc))

def _record_failed_import(filename: str, source_type: str, error_msg: str):
    try:
        report = ImportReport(
            filename=filename,
            source_type=source_type,
            status='Failed',
            error_message=error_msg[:1000]
        )
        db.session.add(report)
        log = ActivityLog(
            action=f"Failed Import ({source_type})",
            details=f"Import failed for '{filename}': {error_msg[:500]}"
        )
        db.session.add(log)
        db.session.commit()
    except Exception:
        db.session.rollback()
    return False, f"Report import failed: {error_msg}"

def _upsert_asset(ip: str, mac: str, hostname: str, vendor: str, status: str, source: str) -> Asset:
    ip = ip.strip()
    mac = (mac or '').strip().upper()
    hostname = (hostname or '').strip()
    vendor = (vendor or '').strip()

    asset = None
    if mac:
        asset = Asset.query.filter_by(ip_address=ip, mac_address=mac).first()
    if not asset:
        asset = Asset.query.filter_by(ip_address=ip).first()

    if asset:
        if hostname:
            asset.hostname = hostname
        if vendor:
            asset.vendor = vendor
        if mac and not asset.mac_address:
            asset.mac_address = mac
        asset.status = status
        asset.source = source
        asset.import_date = datetime.utcnow()
    else:
        asset = Asset(
            ip_address=ip,
            mac_address=mac,
            hostname=hostname,
            vendor=vendor,
            status=status,
            source=source,
            import_date=datetime.utcnow()
        )
        db.session.add(asset)
    db.session.flush()
    return asset

def _parse_angry_ip_csv(path_obj: Path, filename: str) -> int:
    raw_text = path_obj.read_text(encoding='utf-8-sig', errors='replace')
    lines = [line for line in raw_text.splitlines() if line.strip() and not line.strip().startswith('#')]
    if not lines:
        raise ValueError("CSV file contains no parsable header or data rows.")

    reader = csv.DictReader(io.StringIO('\n'.join(lines)))
    if not reader.fieldnames:
        raise ValueError("CSV header row is missing.")

    normalized_headers = [h.strip().lower() for h in reader.fieldnames if h]
    if 'ip' not in normalized_headers and 'ip address' not in normalized_headers:
        raise ValueError("Invalid Angry IP CSV structure: required 'IP' column not found.")

    count = 0
    for row in reader:
        row_map = {k.strip().lower(): (v or '').strip() for k, v in row.items() if k}
        ip = row_map.get('ip') or row_map.get('ip address')
        if not ip:
            continue

        hostname = row_map.get('hostname', '')
        mac = row_map.get('mac', '') or row_map.get('mac address', '')
        vendor = row_map.get('vendor', '') or row_map.get('mac vendor', '')
        ping_val = row_map.get('ping', '') or row_map.get('ping (ms)', '')
        status = 'down' if ping_val.lower() in ('[n/a]', 'n/a', 'timed out', 'dead') else 'up'

        asset = _upsert_asset(ip, mac, hostname, vendor, status, 'Angry IP CSV')

        ports_str = row_map.get('ports', '') or row_map.get('open ports', '')
        if ports_str and ports_str.lower() not in ('[n/a]', 'n/a', 'none'):
            for token in ports_str.replace(',', ' ').split():
                if token.isdigit():
                    port_num = int(token)
                    if 1 <= port_num <= 65535:
                        existing_po = PortObservation.query.filter_by(
                            asset_id=asset.id, port=port_num, protocol='tcp'
                        ).first()
                        if not existing_po:
                            db.session.add(PortObservation(
                                asset_id=asset.id,
                                port=port_num,
                                protocol='tcp',
                                state='open',
                                service='observed',
                                banner='Angry IP CSV Port Observation'
                            ))
        count += 1

    if count == 0:
        raise ValueError("No valid host rows found in Angry IP CSV.")
    return count

def _parse_nmap_xml(path_obj: Path, filename: str) -> int:
    try:
        tree = ET.parse(str(path_obj))
    except ET.ParseError as pe:
        raise ValueError(f"Malformed XML syntax: {str(pe)}")

    root = tree.getroot()
    if root.tag != 'nmaprun':
        raise ValueError("Invalid Nmap XML report: root element must be <nmaprun>.")

    hosts = root.findall('host')
    if not hosts:
        raise ValueError("Nmap XML contains no <host> records.")

    count = 0
    for host in hosts:
        status_el = host.find('status')
        state = status_el.get('state', 'up') if status_el is not None else 'up'

        ip = ''
        mac = ''
        vendor = ''
        for addr in host.findall('address'):
            atype = addr.get('addrtype', '')
            if atype == 'ipv4':
                ip = addr.get('addr', '').strip()
            elif atype == 'mac':
                mac = addr.get('addr', '').strip()
                vendor = addr.get('vendor', '').strip()

        if not ip:
            continue

        hostname = ''
        hn_el = host.find('hostnames/hostname')
        if hn_el is not None:
            hostname = hn_el.get('name', '').strip()

        asset = _upsert_asset(ip, mac, hostname, vendor, state, 'Nmap XML')

        ports_el = host.find('ports')
        if ports_el is not None:
            for port_el in ports_el.findall('port'):
                portid_str = port_el.get('portid', '')
                if not portid_str.isdigit():
                    continue
                port_num = int(portid_str)
                proto = port_el.get('protocol', 'tcp').lower()

                state_el = port_el.find('state')
                p_state = state_el.get('state', 'open') if state_el is not None else 'open'

                svc_el = port_el.find('service')
                svc_name = svc_el.get('name', '') if svc_el is not None else ''
                product = svc_el.get('product', '') if svc_el is not None else ''
                version = svc_el.get('version', '') if svc_el is not None else ''
                banner = f"{product} {version}".strip()

                if p_state in ('open', 'filtered'):
                    po = PortObservation.query.filter_by(
                        asset_id=asset.id, port=port_num, protocol=proto
                    ).first()
                    if po:
                        po.state = p_state
                        po.service = svc_name
                        po.banner = banner
                        po.observed_at = datetime.utcnow()
                    else:
                        db.session.add(PortObservation(
                            asset_id=asset.id,
                            port=port_num,
                            protocol=proto,
                            state=p_state,
                            service=svc_name,
                            banner=banner
                        ))

                    if p_state == 'open':
                        title = f"Port Observation: {port_num}/{proto} ({svc_name or 'unidentified'})"
                        existing_finding = Finding.query.filter_by(
                            asset_id=asset.id, port=port_num, title=title
                        ).first()
                        if not existing_finding:
                            db.session.add(Finding(
                                asset_id=asset.id,
                                host_identifier=ip,
                                port=port_num,
                                service=svc_name,
                                title=title,
                                severity='Info',
                                reference_id='',
                                score=0.0,
                                description=(
                                    f"Nmap observed open port {port_num}/{proto} reporting service '{svc_name or 'unknown'}'. "
                                    f"Banner: {banner or 'N/A'}. Open ports are indicators for review, not confirmed vulnerabilities."
                                ),
                                solution="Confirm that this network service is required, authorized, and restricted to trusted hosts.",
                                source_report=filename,
                                status_state='New'
                            ))
        count += 1

    if count == 0:
        raise ValueError("No valid IPv4 host entries were found in the Nmap XML file.")
    return count

def _parse_openvas_xml(path_obj: Path, filename: str) -> int:
    try:
        tree = ET.parse(str(path_obj))
    except ET.ParseError as pe:
        raise ValueError(f"Malformed XML syntax: {str(pe)}")

    root = tree.getroot()
    if root.tag not in ('report', 'get_reports_response', 'results'):
        raise ValueError("Invalid Greenbone/OpenVAS XML structure: unexpected root tag.")

    results = root.findall('.//result')
    if not results:
        raise ValueError("OpenVAS XML contains no <result> elements.")

    severity_map = {
        'critical': 'Critical',
        'alarm': 'Critical',
        'high': 'High',
        'medium': 'Medium',
        'low': 'Low',
        'log': 'Info',
        'info': 'Info'
    }

    count = 0
    for res in results:
        host_el = res.find('host')
        host_str = host_el.text.strip() if (host_el is not None and host_el.text) else ''
        if not host_str:
            continue

        port_el = res.find('port')
        port_raw = port_el.text.strip() if (port_el is not None and port_el.text) else ''
        port_num = None
        service_name = ''
        if '/' in port_raw:
            left, right = port_raw.split('/', 1)
            if left.strip().isdigit():
                port_num = int(left.strip())
            service_name = right.strip()
        elif port_raw.isdigit():
            port_num = int(port_raw)

        name_el = res.find('name')
        title = name_el.text.strip() if (name_el is not None and name_el.text) else 'Imported Scanner Observation'

        threat_el = res.find('threat')
        threat_raw = threat_el.text.strip().lower() if (threat_el is not None and threat_el.text) else 'info'
        severity = severity_map.get(threat_raw, 'Info')

        score_val = 0.0
        sev_el = res.find('severity')
        if sev_el is not None and sev_el.text:
            try:
                score_val = float(sev_el.text.strip())
            except ValueError:
                score_val = 0.0

        desc_el = res.find('description')
        description = desc_el.text.strip() if (desc_el is not None and desc_el.text) else ''

        sol_el = res.find('solution')
        solution = sol_el.text.strip() if (sol_el is not None and sol_el.text) else (
            "Validate this finding against the target host configuration and vendor security documentation."
        )

        # Extract explicitly provided references from <nvt><refs><ref> or text without inventing CVEs
        refs_found = []
        for ref_el in res.findall('.//ref'):
            ref_id = ref_el.get('id', '').strip()
            if ref_id:
                refs_found.append(ref_id)
        if not refs_found:
            # Also support explicit reference tags inside description if present in the report
            matches = re.findall(r'\b(?:DEMO-REF-\d{3,6}|REF-\d{3,6})\b', description)
            refs_found.extend(matches)

        reference_id = ', '.join(sorted(set(refs_found)))

        asset = Asset.query.filter_by(ip_address=host_str).first()
        if not asset:
            asset = Asset.query.filter_by(hostname=host_str).first()
        asset_id = asset.id if asset else None

        finding = Finding(
            asset_id=asset_id,
            host_identifier=host_str,
            port=port_num,
            service=service_name,
            title=title[:255],
            severity=severity,
            reference_id=reference_id[:255],
            score=score_val,
            description=description,
            solution=solution,
            source_report=filename,
            status_state='New'
        )
        db.session.add(finding)
        count += 1

    if count == 0:
        raise ValueError("No valid <result> entries with host identifiers were found in OpenVAS XML.")
    return count
