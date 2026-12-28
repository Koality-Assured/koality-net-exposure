"""Unit, golden-file, idempotence, and security tests for the nmap XML parser."""

from __future__ import annotations

import codecs
import hashlib
import random
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

from net_exposure.errors import NmapParseError, UsageError
from net_exposure.parser import parse_nmap_xml, parse_nmap_xml_file, serialize_inventory

FIXTURES_DIR = Path(__file__).parent / "fixtures"
GOLDEN_DIR = Path(__file__).parent / "golden"
PROFILE_HASH = "0" * 64


@pytest.mark.parametrize("name", ["nmap_7_80", "nmap_7_92", "nmap_7_99_3"])
def test_golden_fixtures(name: str) -> None:
    xml_path = FIXTURES_DIR / f"{name}.xml"
    golden_path = GOLDEN_DIR / f"{name}.inventory.json"

    inventory = parse_nmap_xml_file(xml_path, profile_hash=PROFILE_HASH)
    actual_bytes = serialize_inventory(inventory)
    expected_bytes = golden_path.read_bytes()

    assert b"\r\n" not in actual_bytes
    assert actual_bytes == expected_bytes


@pytest.mark.parametrize("name", ["nmap_7_80", "nmap_7_92", "nmap_7_99_3"])
def test_idempotence_under_reordering(name: str) -> None:
    xml_bytes = (FIXTURES_DIR / f"{name}.xml").read_bytes()
    baseline_bytes = serialize_inventory(
        parse_nmap_xml(xml_bytes, profile_hash=PROFILE_HASH)
    )

    # Parse without doctype header using stdlib solely to shuffle element order
    # in the synthetic test fixture.
    stripped = xml_bytes.replace(b"<!DOCTYPE nmaprun>\n", b"")
    rng = random.Random(42)

    for _ in range(5):
        root = ET.fromstring(stripped)

        # Shuffle direct <host> children
        hosts = root.findall("host")
        host_indices = [i for i, child in enumerate(list(root)) if child.tag == "host"]
        rng.shuffle(hosts)
        for idx, host in zip(host_indices, hosts, strict=True):
            root[idx] = host

        for host in hosts:
            # Shuffle <address> children
            addrs = [c for c in list(host) if c.tag == "address"]
            addr_indices = [
                i for i, child in enumerate(list(host)) if child.tag == "address"
            ]
            rng.shuffle(addrs)
            for idx, addr in zip(addr_indices, addrs, strict=True):
                host[idx] = addr

            # Shuffle <hostname> children
            hostnames = host.find("hostnames")
            if hostnames is not None:
                hns = list(hostnames)
                rng.shuffle(hns)
                hostnames[:] = hns

            # Shuffle <port>, <cpe>, and <script> children
            ports_el = host.find("ports")
            if ports_el is not None:
                port_children = [c for c in list(ports_el) if c.tag == "port"]
                port_indices = [
                    i for i, child in enumerate(list(ports_el)) if child.tag == "port"
                ]
                rng.shuffle(port_children)
                for idx, port_el in zip(port_indices, port_children, strict=True):
                    ports_el[idx] = port_el

                for port_el in port_children:
                    svc = port_el.find("service")
                    if svc is not None:
                        cpes = list(svc)
                        rng.shuffle(cpes)
                        svc[:] = cpes
                    scripts = [c for c in list(port_el) if c.tag == "script"]
                    s_indices = [
                        i
                        for i, child in enumerate(list(port_el))
                        if child.tag == "script"
                    ]
                    rng.shuffle(scripts)
                    for idx, s in zip(s_indices, scripts, strict=True):
                        port_el[idx] = s

            # Shuffle <hostscript> children
            hs = host.find("hostscript")
            if hs is not None:
                hs_children = list(hs)
                rng.shuffle(hs_children)
                hs[:] = hs_children

        shuffled_bytes = ET.tostring(root, encoding="utf-8", xml_declaration=True)
        actual_bytes = serialize_inventory(
            parse_nmap_xml(shuffled_bytes, profile_hash=PROFILE_HASH)
        )
        assert actual_bytes == baseline_bytes


def test_canonical_ip_and_port_ordering() -> None:
    xml_data = b"""<?xml version="1.0" encoding="UTF-8"?>
    <!DOCTYPE nmaprun>
    <nmaprun scanner="nmap" version="7.993" xmloutputversion="1.05">
      <host><address addr="192.0.2.100" addrtype="ipv4"/><ports/></host>
      <host><address addr="2001:db8::10" addrtype="ipv6"/><ports/></host>
      <host><address addr="192.0.2.2" addrtype="ipv4"/><ports>
        <port protocol="udp" portid="161"><state state="open"/></port>
        <port protocol="tcp" portid="8080"><state state="open"/></port>
        <port protocol="tcp" portid="9"><state state="open"/></port>
        <port protocol="udp" portid="53"><state state="open"/></port>
      </ports></host>
      <host><address addr="192.0.2.10" addrtype="ipv4"/><ports/></host>
      <host><address addr="2001:db8::2" addrtype="ipv6"/><ports/></host>
    </nmaprun>
    """
    inv = parse_nmap_xml(xml_data)
    addrs = [h["addresses"][0]["addr"] for h in inv["hosts"]]
    assert addrs == [
        "192.0.2.2",
        "192.0.2.10",
        "192.0.2.100",
        "2001:db8::2",
        "2001:db8::10",
    ]
    ports = [(p["protocol"], p["portid"]) for p in inv["hosts"][0]["ports"]]
    assert ports == [("tcp", 9), ("tcp", 8080), ("udp", 53), ("udp", 161)]


def test_timestamps_separated_from_deterministic_core() -> None:
    xml_a = b"""<?xml version="1.0" encoding="UTF-8"?>
    <nmaprun scanner="nmap" args="nmap -sV -oX a.xml" start="1700000000" startstr="T0" version="7.993" xmloutputversion="1.05">
      <host><address addr="192.0.2.1" addrtype="ipv4"/><ports>
        <port protocol="tcp" portid="443"><state state="open"/><service name="https" method="table" conf="3"/></port>
      </ports></host>
      <runstats><finished time="1700000010" timestr="T1" elapsed="10.0" exit="success"/></runstats>
    </nmaprun>"""
    xml_b = b"""<?xml version="1.0" encoding="UTF-8"?>
    <nmaprun scanner="nmap" args="nmap -sV -oX b.xml" start="1800000000" startstr="T2" version="7.993" xmloutputversion="1.05">
      <host><address addr="192.0.2.1" addrtype="ipv4"/><ports>
        <port protocol="tcp" portid="443"><state state="open"/><service name="https" method="table" conf="3"/></port>
      </ports></host>
      <runstats><finished time="1800000099" timestr="T3" elapsed="99.0" exit="success"/></runstats>
    </nmaprun>"""

    inv_a = parse_nmap_xml(xml_a, profile_hash=PROFILE_HASH)
    inv_b = parse_nmap_xml(xml_b, profile_hash=PROFILE_HASH)

    assert inv_a["scan_metadata"] == inv_b["scan_metadata"]
    assert inv_a["hosts"] == inv_b["hosts"]
    assert inv_a["run_metadata"] != inv_b["run_metadata"]


def test_script_sha256_matches_verbatim_utf8_output() -> None:
    inv = parse_nmap_xml_file(FIXTURES_DIR / "nmap_7_99_3.xml")
    v6_host = inv["hosts"][-1]
    script = v6_host["ports"][0]["scripts"][0]
    assert script["id"] == "http-title"
    assert script["output"] == "Edge — Ready"
    assert (
        script["sha256"] == hashlib.sha256("Edge — Ready".encode("utf-8")).hexdigest()
    )


def test_rejects_xxe_and_billion_laughs() -> None:
    payloads = [
        # External entity XXE
        b"""<?xml version="1.0"?>
        <!DOCTYPE nmaprun [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
        <nmaprun version="7.92" xmloutputversion="1.05">&xxe;</nmaprun>""",
        # Billion laughs entity expansion bomb
        b"""<?xml version="1.0"?>
        <!DOCTYPE lolz [
          <!ENTITY lol "lol">
          <!ENTITY lol2 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">
          <!ENTITY lol3 "&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;">
        ]>
        <nmaprun version="7.92" xmloutputversion="1.05">&lol3;</nmaprun>""",
        # External DTD SYSTEM reference
        b"""<?xml version="1.0"?>
        <!DOCTYPE nmaprun SYSTEM "http://example.invalid/evil.dtd">
        <nmaprun version="7.92" xmloutputversion="1.05"/>""",
        # External DTD PUBLIC reference
        b"""<?xml version="1.0"?>
        <!DOCTYPE nmaprun PUBLIC "-//Evil//DTD//EN" "http://example.invalid/evil.dtd">
        <nmaprun version="7.92" xmloutputversion="1.05"/>""",
        # Internal DTD subset even without entity
        b"""<?xml version="1.0"?>
        <!DOCTYPE nmaprun [<!ELEMENT nmaprun ANY>]>
        <nmaprun version="7.92" xmloutputversion="1.05"/>""",
        # Bare DOCTYPE with non-nmaprun root name
        b"""<?xml version="1.0"?>
        <!DOCTYPE other>
        <nmaprun version="7.92" xmloutputversion="1.05"/>""",
    ]
    for payload in payloads:
        with pytest.raises(NmapParseError, match="Unsafe XML rejected"):
            parse_nmap_xml(payload)


@pytest.mark.parametrize(
    ("bom", "encoding"),
    [
        (b"", "utf-16"),
        (codecs.BOM_UTF16_LE, "utf-16-le"),
        (codecs.BOM_UTF16_BE, "utf-16-be"),
    ],
)
def test_rejects_utf16_dtd_attacks(bom: bytes, encoding: str) -> None:
    attack_docs = [
        '<?xml version="1.0" encoding="UTF-16"?>'
        '<!DOCTYPE nmaprun [<!ATTLIST nmaprun foo CDATA "bar">]>'
        '<nmaprun version="7.92" xmloutputversion="1.05"/>',
        '<?xml version="1.0" encoding="UTF-16"?>'
        '<!DOCTYPE nmaprun SYSTEM "http://example.invalid/evil.dtd">'
        '<nmaprun version="7.92" xmloutputversion="1.05"/>',
        '<?xml version="1.0" encoding="UTF-16"?>'
        '<!DOCTYPE nmaprun PUBLIC "-//Evil//DTD//EN" "http://example.invalid/evil.dtd">'
        '<nmaprun version="7.92" xmloutputversion="1.05"/>',
    ]
    for doc in attack_docs:
        payload = bom + doc.encode(encoding)
        with pytest.raises(NmapParseError, match="Unsafe XML rejected"):
            parse_nmap_xml(payload)


@pytest.mark.parametrize("encoding", ["utf-16-le", "utf-16-be"])
def test_rejects_utf16_nobom_declared_multibyte(encoding: str) -> None:
    enc_label = encoding.upper()
    doc = (
        f'<?xml version="1.0" encoding="{enc_label}"?>'
        '<!DOCTYPE nmaprun [<!ATTLIST nmaprun foo CDATA "bar">]>'
        '<nmaprun version="7.92" xmloutputversion="1.05"/>'
    )
    with pytest.raises(NmapParseError):
        parse_nmap_xml(doc.encode(encoding))


def test_allows_comment_and_cdata_containing_entity_text() -> None:
    xml_data = b"""<?xml version="1.0" encoding="UTF-8"?>
    <!DOCTYPE nmaprun>
    <!-- Harmless comment mentioning <!ENTITY foo "bar"> and <!DOCTYPE x [ -->
    <nmaprun scanner="nmap" version="7.993" xmloutputversion="1.05">
      <host>
        <address addr="192.0.2.5" addrtype="ipv4"/>
        <ports>
          <port protocol="tcp" portid="80">
            <state state="open"/>
            <service name="http" method="table" conf="3"/>
            <script id="banner" output="ok"><![CDATA[<!ENTITY note "literal">]]></script>
          </port>
        </ports>
      </host>
    </nmaprun>
    """
    inv = parse_nmap_xml(xml_data)
    assert inv["hosts"][0]["addresses"][0]["addr"] == "192.0.2.5"
    assert inv["hosts"][0]["ports"][0]["scripts"][0]["id"] == "banner"


def test_duplicate_ports_canonical_tie_break_is_order_independent() -> None:
    xml_a = b"""<?xml version="1.0" encoding="UTF-8"?>
    <nmaprun scanner="nmap" version="7.993" xmloutputversion="1.05">
      <host>
        <address addr="192.0.2.1" addrtype="ipv4"/>
        <ports>
          <port protocol="tcp" portid="443"><state state="open" reason="syn-ack"/></port>
          <port protocol="tcp" portid="443"><state state="filtered" reason="no-response"/></port>
        </ports>
      </host>
    </nmaprun>
    """
    xml_b = b"""<?xml version="1.0" encoding="UTF-8"?>
    <nmaprun scanner="nmap" version="7.993" xmloutputversion="1.05">
      <host>
        <address addr="192.0.2.1" addrtype="ipv4"/>
        <ports>
          <port protocol="tcp" portid="443"><state state="filtered" reason="no-response"/></port>
          <port protocol="tcp" portid="443"><state state="open" reason="syn-ack"/></port>
        </ports>
      </host>
    </nmaprun>
    """
    assert serialize_inventory(parse_nmap_xml(xml_a)) == serialize_inventory(
        parse_nmap_xml(xml_b)
    )


def test_rejects_malformed_and_invalid_inputs() -> None:
    bad_inputs = [
        b"",
        b"   \n  ",
        b"<nmaprun version='7.92' xmloutputversion='1.05'>",
        b"<otherroot version='7.92' xmloutputversion='1.05'/>",
        b"<nmaprun xmloutputversion='1.05'/>",
        b"<nmaprun version='7.92'/>",
        b"""<nmaprun version="7.92" xmloutputversion="1.05">
              <host><address addr="192.0.2.1" addrtype="ipv4"/><ports>
                <port protocol="tcp" portid="70000"><state state="open"/></port>
              </ports></host>
            </nmaprun>""",
        b"""<nmaprun version="7.92" xmloutputversion="1.05">
              <host><address addr="192.0.2.1" addrtype="ipv4"/><ports>
                <port protocol="tcp" portid="1_0"><state state="open"/></port>
              </ports></host>
            </nmaprun>""",
        b"""<nmaprun version="7.92" xmloutputversion="1.05">
              <host><address addr="192.0.2.1" addrtype="ipv4"/><ports>
                <port protocol="tcp" portid="+80"><state state="open"/></port>
              </ports></host>
            </nmaprun>""",
        b"""<nmaprun version="7.92" xmloutputversion="1.05">
              <host><address addr="192.0.2.1" addrtype="ipv4"/><ports>
                <port protocol="tcp" portid=" 80 "><state state="open"/></port>
              </ports></host>
            </nmaprun>""",
        b"""<nmaprun version="7.92" xmloutputversion="1.05">
              <host><address addr="192.0.2.1" addrtype="ipv4"/><ports>
                <port protocol="tcp" portid="80"><state state="open"/>
                  <service name="http" conf="11"/>
                </port>
              </ports></host>
            </nmaprun>""",
        b"""<nmaprun version="7.92" xmloutputversion="1.05">
              <runstats><finished elapsed="NaN"/></runstats>
            </nmaprun>""",
        b"""<nmaprun version="7.92" xmloutputversion="1.05">
              <runstats><finished elapsed="-1.5"/></runstats>
            </nmaprun>""",
        (
            b'<nmaprun version="7.92" xmloutputversion="1.05" start="'
            + b"1" * 5000
            + b'"/>'
        ),
    ]
    for bad in bad_inputs:
        with pytest.raises(NmapParseError):
            parse_nmap_xml(bad)


def test_negative_zero_elapsed_normalized_to_positive_zero() -> None:
    xml_data = b"""<nmaprun version="7.92" xmloutputversion="1.05">
      <runstats><finished elapsed="-0.0"/></runstats>
    </nmaprun>"""
    inv = parse_nmap_xml(xml_data)
    assert b'"elapsed_seconds": 0.0' in serialize_inventory(inv)


def test_rejects_invalid_profile_hash() -> None:
    xml_path = FIXTURES_DIR / "nmap_7_80.xml"
    for bad in ("not-a-hex-hash", "0" * 64 + "\n", " " + "0" * 64, "0" * 64 + " "):
        with pytest.raises(UsageError, match="profile-hash"):
            parse_nmap_xml_file(xml_path, profile_hash=bad)
