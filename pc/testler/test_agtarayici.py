"""Çalıştırma: pc klasöründe  py -3 -m unittest discover -s testler"""
import struct
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from agtarayici import ag, gecmis, kesif, protokol  # noqa: E402
from agtarayici.siniflandir import DeviceFacts, OuiDb, UpnpInfo, best_name, classify  # noqa: E402


def ip(text):
    return ag.parse_ip(text)


def dns_response(*records):
    body = bytearray()
    for name, rtype, data in records:
        body += protokol.encode_name(name) + struct.pack(">HHIH", rtype, 1, 120, len(data)) + data
    return struct.pack(">HHHHHH", 0, 0x8400, 0, len(records), 0, 0) + bytes(body)


class AgTest(unittest.TestCase):
    def test_ip_parse_format_and_hosts(self):
        self.assertEqual("192.168.1.42", ag.format_ip(ip("192.168.1.42")))
        self.assertIsNone(ag.parse_ip("192.168.01.1"))
        self.assertIsNone(ag.parse_ip("1.2.3.256"))
        hosts = ag.hosts(ip("192.168.1.42"), 24)
        self.assertEqual((254, "192.168.1.1", "192.168.1.254"), (len(hosts), ag.format_ip(hosts[0]), ag.format_ip(hosts[-1])))
        self.assertEqual("10.20.30.0/24", ag.subnet_text(ip("10.20.30.40"), 8))
        self.assertEqual("42.1.168.192.in-addr.arpa", ag.reverse_name(ip("192.168.1.42")))

    def test_mac_helpers(self):
        self.assertEqual("C0:B1:01:0B:66:93", ag.normalize_mac("c0-b1-01-0b-66-93"))
        self.assertTrue(ag.is_randomized_mac("16:85:5F:BA:DB:AA"))
        self.assertEqual("24:18:C6:15:B7:EF", ag.mac_from_router_placeholder("unknown2418c615b7ef.home"))
        self.assertIsNone(ag.mac_from_router_placeholder("Redmi-Note-11S.home"))

    def test_arp_table_parses_any_language(self):
        text = """
Arabirim: 192.168.1.129 --- 0x10
  İnternet Adresi       Fiziksel Adres        Tür
  192.168.1.1           04-e7-95-22-98-dc     dinamik
  192.168.1.255         ff-ff-ff-ff-ff-ff     statik
  224.0.0.22            01-00-5e-00-00-16     statik
"""
        self.assertEqual({ip("192.168.1.1"): "04:E7:95:22:98:DC"}, ag.parse_arp_table(text))

    def test_neighbor_json_keeps_live_states_only(self):
        text = '[{"IPAddress":"192.168.1.1","LinkLayerAddress":"04-E7-95-22-98-DC","State":"Reachable"},' \
               '{"IPAddress":"192.168.1.77","LinkLayerAddress":"00-00-00-00-00-00","State":"Unreachable"},' \
               '{"IPAddress":"192.168.1.56","LinkLayerAddress":"EC-FA-BC-01-02-03","State":"Stale"}]'
        self.assertEqual({ip("192.168.1.1"): "04:E7:95:22:98:DC", ip("192.168.1.56"): "EC:FA:BC:01:02:03"},
                         kesif.parse_neighbors_json(text))


class ProtokolTest(unittest.TestCase):
    def test_dns_round_trip(self):
        query = protokol.dns_query(0x1234, ["_http._tcp.local"], protokol.TYPE_PTR, True)
        self.assertEqual(0x1234, protokol.transaction_id(query))
        packet = dns_response(
            ("_http._tcp.local", protokol.TYPE_PTR, protokol.encode_name("Bahce._http._tcp.local")),
            ("Bahce._http._tcp.local", protokol.TYPE_SRV, struct.pack(">HHH", 0, 0, 80) + protokol.encode_name("esp32-cam.local")),
            ("esp32-cam.local", protokol.TYPE_A, bytes([192, 168, 1, 56])),
            ("Bahce._http._tcp.local", protokol.TYPE_TXT, b"\x0cmd=ESP32-CAM"),
        )
        records = protokol.parse_records(packet)
        self.assertEqual(4, len(records))
        self.assertEqual(("esp32-cam.local", 80), (records[1].target, records[1].port))
        self.assertEqual("192.168.1.56", ag.format_ip(records[2].address))
        self.assertEqual("ESP32-CAM", records[3].txt["md"])

    def test_dns_survives_bad_packets(self):
        self.assertEqual([], protokol.parse_records(b"\x00" * 5))
        looping = bytes([0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 0, 0, 4, 1, 2, 3, 4])
        self.assertEqual([], protokol.parse_records(looping))

    def test_netbios_request_and_response(self):
        request = protokol.netbios_request(7)
        self.assertEqual(50, len(request))
        self.assertEqual(b"CK", request[13:15])
        names = b"".join(n.ljust(15).encode() + bytes([0]) + struct.pack(">H", f) for n, f in (("MASAUSTU", 0x0400), ("WORKGROUP", 0x8400)))
        rdata = bytes([2]) + names + bytes([0x3C, 0x7C, 0x3F, 0x11, 0x22, 0x33])
        packet = struct.pack(">HHHHHH", 7, 0x8400, 0, 1, 0, 0) + request[12:46] + struct.pack(">HHIH", 0x21, 1, 0, len(rdata)) + rdata
        status = protokol.parse_netbios(packet)
        self.assertEqual(("MASAUSTU", "WORKGROUP", "3C:7C:3F:11:22:33"), (status.name, status.group, status.mac))
        self.assertIsNone(protokol.parse_netbios(packet[:40]))

    def test_http_ssdp_and_xml(self):
        response = protokol.parse_http("HTTP/1.1 200 OK\r\nServer: lighttpd\r\n\r\n<title> Modem &amp; Router </title>")
        self.assertEqual((200, "lighttpd", "Modem & Router"), (response.status, response.headers["server"], response.title))
        self.assertIsNone(protokol.parse_http("garbage"))
        headers = protokol.parse_ssdp("HTTP/1.1 200 OK\r\nLOCATION: http://192.168.1.1:5000/d.xml\r\nSERVER: Linux\r\n\r\n")
        self.assertEqual("http://192.168.1.1:5000/d.xml", headers["location"])
        self.assertEqual("H298A", protokol.xml_tag("<device><modelName>H298A</modelName></device>", "modelName"))

    def test_mdns_absorb(self):
        info = kesif.MdnsInfo([], [], [], {})
        new_types = kesif.absorb_mdns(info, [
            protokol.Record("_services._dns-sd._udp.local", protokol.TYPE_PTR, target="_custom._tcp.local"),
            protokol.Record("_googlecast._tcp.local", protokol.TYPE_PTR, target="Salon TV._googlecast._tcp.local"),
            protokol.Record("56.1.168.192.in-addr.arpa", protokol.TYPE_PTR, target="kamera.local"),
        ])
        self.assertEqual(["_custom._tcp.local"], new_types)
        self.assertEqual((["_googlecast._tcp"], ["Salon TV"], ["kamera"]), (info.services, info.instances, info.hostnames))


class SiniflandirTest(unittest.TestCase):
    def test_oui_longest_prefix_and_randomized(self):
        db = OuiDb.parse(["2C16BD\tGenel\n", "2C16BD8\tShenzhen elink smart\n", "bozuk\n"])
        self.assertEqual("Shenzhen elink smart", db.vendor_of("2C:16:BD:85:90:B3"))
        self.assertEqual("Genel", db.vendor_of("2C:16:BD:15:90:B3"))
        self.assertIsNone(db.vendor_of("16:85:5F:BA:DB:AA"))

    def test_real_oui_file_loads(self):
        db = OuiDb.load()
        self.assertGreater(len(db.vendors), 50_000)
        self.assertEqual("Espressif", db.vendor_of("EC:FA:BC:01:02:03"))

    def test_classification_rules(self):
        cases = [
            (DeviceFacts(ip("192.168.1.1"), is_gateway=True), "ROUTER"),
            (DeviceFacts(ip("192.168.1.21"), reverse_dns="ap.home", vendor="Routerboard.com"), "ROUTER"),
            (DeviceFacts(ip("192.168.1.252"), vendor="Espressif"), "IOT"),
            (DeviceFacts(ip("192.168.1.56"), vendor="Espressif", mdns_hostnames=["esp32-cam"]), "CAMERA"),
            (DeviceFacts(ip("192.168.1.30"), mdns_services=["_googlecast._tcp"]), "TV"),
            (DeviceFacts(ip("192.168.1.57"), vendor="Espressif", open_ports={80, 81}), "CAMERA"),
            (DeviceFacts(ip("192.168.1.31"), open_ports={9100}), "PRINTER"),
            (DeviceFacts(ip("192.168.1.32"), netbios_name="MASAUSTU"), "COMPUTER"),
            (DeviceFacts(ip("192.168.1.33"), mac="16:85:5F:BA:DB:AA"), "PHONE"),
            (DeviceFacts(ip("192.168.1.67"), reverse_dns="rockrobo.home"), "IOT"),
            (DeviceFacts(ip("192.168.1.40"), reverse_dns="salon-tv.home"), "TV"),
            (DeviceFacts(ip("192.168.1.41"), reverse_dns="gtvbox.home"), "UNKNOWN"),
        ]
        for facts, expected in cases:
            self.assertEqual(expected, classify(facts).type, facts)

    def test_best_name(self):
        self.assertEqual("Salon TV", best_name(DeviceFacts(ip("192.168.1.30"), mdns_hostnames=["abc"], upnp=UpnpInfo(friendly_name="Salon TV"))))
        self.assertEqual("FN-LINK", best_name(DeviceFacts(ip("192.168.1.250"), reverse_dns="unknown2418c615b7ef.home", vendor="FN-LINK")))
        self.assertEqual("Modem", best_name(DeviceFacts(ip("192.168.1.1"), is_gateway=True)))
        self.assertEqual("192.168.1.9", best_name(DeviceFacts(ip("192.168.1.9"))))


class GecmisTest(unittest.TestCase):
    def test_new_devices_only_after_first_scan_and_offline(self):
        router = classify(DeviceFacts(ip("192.168.1.1"), mac="04:E7:95:22:98:DC", is_gateway=True))
        first = gecmis.merge([], [router], 1000)
        self.assertEqual(set(), first.new_keys)
        stranger = classify(DeviceFacts(ip("192.168.1.99"), netbios_name="YABANCI"))
        second = gecmis.merge(first.known, [router, stranger], 2000)
        self.assertEqual({"nb:yabanci"}, second.new_keys)
        third = gecmis.merge(second.known, [router], 3000)
        self.assertEqual(["nb:yabanci"], [k.key for k in third.offline])

    def test_alias_match_across_ip_change_and_unique_keys(self):
        phone = classify(DeviceFacts(ip("192.168.1.20"), mdns_hostnames=["Redmi"], reverse_dns="redmi-note.home"))
        first = gecmis.merge([], [phone], 1)
        moved = classify(DeviceFacts(ip("192.168.1.21"), reverse_dns="redmi-note.home"))
        self.assertEqual(set(), gecmis.merge(first.known, [moved], 2).new_keys)
        twins = [classify(DeviceFacts(ip(f"192.168.1.{n}"), upnp=UpnpInfo(friendly_name="Kamera"))) for n in (50, 51)]
        self.assertEqual(2, len(set(gecmis.merge([], twins, 1).key_by_ip.values())))

    def test_save_load_and_label(self):
        router = classify(DeviceFacts(ip("192.168.1.1"), mac="04:E7:95:22:98:DC", is_gateway=True))
        known = gecmis.merge([], [router], 1).known
        with tempfile.TemporaryDirectory() as folder:
            gecmis.set_label(known, "192.168.1.1", "  Ev modemi ")
            gecmis.save("192.168.1.0/24", known, Path(folder))
            loaded = gecmis.load("192.168.1.0/24", Path(folder))
            self.assertEqual("Ev modemi", loaded[0].label)
            (Path(folder) / "bozuk.json").write_text("{", encoding="utf-8")
            with self.assertRaises(OSError):
                gecmis.load("bozuk", Path(folder))


class CliTest(unittest.TestCase):
    def test_cli_imports_and_help_exits_cleanly(self):
        from agtarayici import cli
        with self.assertRaises(SystemExit) as raised:
            cli.main(["-h"])
        self.assertEqual(0, raised.exception.code)


if __name__ == "__main__":
    unittest.main()
