import ipaddress
import subprocess
import os
import shutil
from pathlib import Path
from datetime import datetime
from app import db
from app.models import ActivityLog
from app.services.parser import parse_and_store_report

FIXED_CONSERVATIVE_PORTS = "21,22,23,25,53,80,110,139,443,445,1433,3306,3389,8080"

def is_safe_private_ip(target_str: str):
    """
    Validates that target_str is an RFC1918 private IPv4 address or CIDR range (/24 or smaller).
    Rejects public, loopback, link-local, multicast, unspecified, IPv6, malformed, and broad (> /24) ranges.
    """
    if not target_str or not isinstance(target_str, str):
        return False, "Target cannot be empty."
        
    cleaned = target_str.strip()
    try:
        net = ipaddress.ip_network(cleaned, strict=False)
        
        if net.version != 4:
            return False, "Only IPv4 addresses and ranges are supported (IPv6 is rejected)."
            
        if net.is_loopback:
            return False, "Loopback addresses (127.0.0.0/8) are prohibited."
            
        if net.is_link_local:
            return False, "Link-local addresses (169.254.0.0/16) are prohibited."
            
        if net.is_multicast:
            return False, "Multicast addresses are prohibited."
            
        if net.is_unspecified:
            return False, "Unspecified addresses (0.0.0.0) are prohibited."
            
        if not net.is_private:
            return False, "Public IP addresses are strictly prohibited. Only RFC1918 private ranges are allowed."

        # Explicit RFC1918 block verification (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16)
        rfc1918_blocks = [
            ipaddress.ip_network("10.0.0.0/8"),
            ipaddress.ip_network("172.16.0.0/12"),
            ipaddress.ip_network("192.168.0.0/16")
        ]
        if not any(net.subnet_of(block) for block in rfc1918_blocks):
            return False, "Target must fall strictly within RFC1918 private ranges (10.0.0.0/8, 172.16.0.0/12, or 192.168.0.0/16)."

        if net.prefixlen < 24:
            return False, "Ranges broader than /24 are rejected to prevent network saturation."
            
        return True, ""
    except ValueError as exc:
        return False, f"Invalid IPv4 address or CIDR notation: {str(exc)}"

def build_nmap_command(nmap_exe: str, preset: str, xml_filepath: str, target_range: str) -> list:
    """Builds a safe, fixed argument list for subprocess.run(shell=False). Never uses -Pn or aggressive flags."""
    if preset == 'ping':
        return [str(nmap_exe), '-sn', '-oX', str(xml_filepath), target_range.strip()]
    elif preset == 'tcp_connect':
        return [str(nmap_exe), '-sT', '-p', FIXED_CONSERVATIVE_PORTS, '-oX', str(xml_filepath), target_range.strip()]
    else:
        raise ValueError("Unsupported scan preset.")

def locate_nmap():
    """Locates the Nmap executable using .env NMAP_PATH, system PATH, or standard OS locations."""
    env_path = os.getenv('NMAP_PATH', '').strip()
    if env_path:
        p = Path(env_path)
        if p.is_file():
            return str(p)
        return None
    
    which_nmap = shutil.which('nmap')
    if which_nmap:
        return which_nmap
        
    common_paths = [
        Path(r"C:\Program Files (x86)\Nmap\nmap.exe"),
        Path(r"C:\Program Files\Nmap\nmap.exe"),
        Path("/usr/bin/nmap"),
        Path("/usr/local/bin/nmap")
    ]
    for candidate in common_paths:
        if candidate.is_file():
            return str(candidate)
            
    return None

def run_local_nmap_scan(target_range: str, preset: str, upload_folder: str):
    """
    Validates target, invokes Nmap safely via subprocess.run(shell=False), and parses valid XML output.
    """
    is_valid, err_msg = is_safe_private_ip(target_range)
    if not is_valid:
        return False, err_msg

    nmap_path = locate_nmap()
    if not nmap_path:
        return False, "Nmap executable was not found. Install Nmap or set NMAP_PATH in your .env file. Report imports remain fully available."

    timestamp_str = datetime.utcnow().strftime('%Y%m%d_%H%M%S_%f')
    xml_filename = f"local_scan_{timestamp_str}.xml"
    xml_filepath = Path(upload_folder) / xml_filename

    try:
        cmd = build_nmap_command(nmap_path, preset, str(xml_filepath), target_range)
    except ValueError as ve:
        return False, str(ve)

    try:
        result = subprocess.run(
            cmd,
            shell=False,
            capture_output=True,
            text=True,
            timeout=180
        )
        
        if result.returncode != 0:
            err_detail = (result.stderr or result.stdout or "Unknown Nmap process failure").strip()
            if "0xc0000022" in err_detail.lower() or result.returncode == 3221225506:
                return False, "Nmap failed with Windows error 0xc0000022 (Access Denied / Npcap DLL permission issue). Run Nmap/Npcap with proper permissions or import reports manually."
            return False, f"Nmap scan failed (Exit Code {result.returncode}): {err_detail}"

        if not xml_filepath.exists() or xml_filepath.stat().st_size == 0:
            return False, "Nmap process exited with code 0, but no valid XML output file was produced."

        parse_ok, parse_msg = parse_and_store_report(str(xml_filepath), xml_filename, 'nmap_xml')
        if not parse_ok:
            return False, f"Nmap finished, but XML output validation failed: {parse_msg}"

        log = ActivityLog(
            action="Local Nmap Scan",
            details=f"Completed '{preset}' scan on {target_range.strip()} ({xml_filename})."
        )
        db.session.add(log)
        db.session.commit()
        return True, f"Local scan succeeded and results were imported from {xml_filename}."

    except subprocess.TimeoutExpired:
        return False, "Nmap scan timed out after 180 seconds. Try scanning a smaller subnet or single IP."
    except PermissionError as pe:
        return False, f"Permission denied when starting Nmap (Windows 0xc0000022 or OS restriction): {str(pe)}. You can still import XML/CSV reports."
    except OSError as ose:
        if getattr(ose, 'winerror', None) == -1073741790 or "0xc0000022" in str(ose).lower():
            return False, f"Windows application error 0xc0000022 blocked Nmap execution: {str(ose)}. Report imports remain available."
        return False, f"OS error while invoking Nmap: {str(ose)}"
    except Exception as exc:
        return False, f"Unexpected error during local Nmap scan: {str(exc)}"
