import pytest

from spray_marshal.targets import (
    TargetError,
    choose_domain_target,
    parse_nmap,
    parse_targets_file,
    validate_host,
)


def _w(tmp_path, name, text):
    p = tmp_path / name
    p.write_text(text, encoding="utf-8")
    return str(p)


def test_validate_host_blocks_injection():
    assert validate_host("10.0.0.1") == "10.0.0.1"
    assert validate_host("dc01.corp.local") == "dc01.corp.local"
    for bad in ("-x", "--flag", "a b", "a;b", "$(x)", "a|b"):
        with pytest.raises(TargetError):
            validate_host(bad)


def test_targets_file_protocols_and_dc(tmp_path):
    f = _w(tmp_path, "t.txt",
           "10.0.0.1 smb,ldap dc\n10.0.0.2 445,5985\n10.0.0.3\n")
    targets = parse_targets_file(f)
    assert targets["10.0.0.1"].is_dc
    assert "ldap" in targets["10.0.0.1"].protocols
    assert targets["10.0.0.2"].protocols == frozenset({"smb", "winrm"})
    assert targets["10.0.0.3"].protocols == frozenset()


def test_targets_cidr_bound(tmp_path):
    f = _w(tmp_path, "t.txt", "10.0.0.0/8 smb\n")
    with pytest.raises(TargetError):
        parse_targets_file(f)


def test_nmap_gnmap(tmp_path):
    g = ("Host: 10.0.0.1 ()\tPorts: 445/open/tcp//microsoft-ds///, "
         "88/open/tcp//kerberos///\tIgnored State: closed (1)\n"
         "Host: 10.0.0.2 ()\tPorts: 22/open/tcp//ssh///\n")
    targets = parse_nmap(_w(tmp_path, "scan.gnmap", g))
    assert "smb" in targets["10.0.0.1"].protocols
    assert targets["10.0.0.1"].is_dc  # port 88
    assert targets["10.0.0.2"].protocols == frozenset({"ssh"})


def test_nmap_xml(tmp_path):
    xml = (
        '<?xml version="1.0"?><nmaprun><host><status state="up"/>'
        '<address addr="10.0.0.5" addrtype="ipv4"/><ports>'
        '<port protocol="tcp" portid="445"><state state="open"/></port>'
        '<port protocol="tcp" portid="1433"><state state="open"/></port>'
        '</ports></host></nmaprun>'
    )
    targets = parse_nmap(_w(tmp_path, "scan.xml", xml))
    assert targets["10.0.0.5"].protocols == frozenset({"smb", "mssql"})


def test_nmap_xml_refuses_entities(tmp_path):
    xml = ('<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY x "y">]>'
           '<nmaprun></nmaprun>')
    with pytest.raises(TargetError):
        parse_nmap(_w(tmp_path, "evil.xml", xml))


def test_choose_domain_target_prefers_dc():
    f = {}
    from spray_marshal.models import Target
    f["10.0.0.9"] = Target("10.0.0.9", frozenset({"smb"}))
    f["10.0.0.1"] = Target("10.0.0.1", frozenset({"smb", "ldap"}), is_dc=True)
    assert choose_domain_target(f) == "10.0.0.1"


def test_validate_domain():
    from spray_marshal.targets import validate_domain
    assert validate_domain("CORP") == "CORP"
    assert validate_domain("corp.local") == "corp.local"
    import pytest as _pt
    for bad in ("-d", "--inject", "a b", "a;b", ""):
        with _pt.raises(TargetError):
            validate_domain(bad)


def test_nmap_xml_accepts_plain_doctype(tmp_path):
    # Real nmap emits "<!DOCTYPE nmaprun>" (no entities) - must be accepted.
    xml = ('<?xml version="1.0"?>\n<!DOCTYPE nmaprun>\n<nmaprun>'
           '<host><status state="up"/>'
           '<address addr="10.0.0.7" addrtype="ipv4"/><ports>'
           '<port protocol="tcp" portid="22"><state state="open"/></port>'
           '</ports></host></nmaprun>')
    targets = parse_nmap(_w(tmp_path, "scan.xml", xml))
    assert targets["10.0.0.7"].protocols == frozenset({"ssh"})
