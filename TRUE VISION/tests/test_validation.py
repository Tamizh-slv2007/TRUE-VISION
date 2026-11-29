from app.services.scanner_svc import is_safe_private_ip, build_nmap_command

def test_valid_rfc1918_private_targets():
    assert is_safe_private_ip("10.0.0.1")[0] is True
    assert is_safe_private_ip("10.20.30.0/24")[0] is True
    assert is_safe_private_ip("172.16.5.0/24")[0] is True
    assert is_safe_private_ip("172.31.255.10")[0] is True
    assert is_safe_private_ip("192.168.1.0/24")[0] is True
    assert is_safe_private_ip("192.168.100.50/32")[0] is True

def test_reject_prohibited_targets():
    # Public IPv4
    assert is_safe_private_ip("8.8.8.8")[0] is False
    assert is_safe_private_ip("1.1.1.0/24")[0] is False
    # Loopback
    assert is_safe_private_ip("127.0.0.1")[0] is False
    # Link-local
    assert is_safe_private_ip("169.254.1.1")[0] is False
    # Multicast
    assert is_safe_private_ip("224.0.0.1")[0] is False
    # Unspecified
    assert is_safe_private_ip("0.0.0.0")[0] is False
    # IPv6
    assert is_safe_private_ip("fe80::1")[0] is False
    assert is_safe_private_ip("::1")[0] is False
    # Overly broad ranges (> /24)
    assert is_safe_private_ip("192.168.0.0/16")[0] is False
    assert is_safe_private_ip("10.0.0.0/8")[0] is False
    assert is_safe_private_ip("172.16.0.0/23")[0] is False
    # Malformed
    assert is_safe_private_ip("not-an-ip")[0] is False
    assert is_safe_private_ip("")[0] is False

def test_nmap_argument_safety():
    ping_cmd = build_nmap_command("/usr/bin/nmap", "ping", "/tmp/out.xml", "192.168.1.0/24")
    assert ping_cmd == ["/usr/bin/nmap", "-sn", "-oX", "/tmp/out.xml", "192.168.1.0/24"]
    assert "-Pn" not in ping_cmd

    tcp_cmd = build_nmap_command("/usr/bin/nmap", "tcp_connect", "/tmp/out.xml", "192.168.1.10")
    assert "-sT" in tcp_cmd
    assert "-Pn" not in tcp_cmd
    assert "-A" not in tcp_cmd
    assert "--script" not in tcp_cmd
