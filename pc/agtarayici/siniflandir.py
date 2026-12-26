"""Üretici (OUI) araması, cihaz türü tahmini ve görünen ad. Kurallar Android sürümüyle aynıdır."""
from __future__ import annotations

import re
import sys
from dataclasses import dataclass, field, replace
from pathlib import Path

from .ag import format_ip, is_randomized_mac, mac_from_router_placeholder, parse_ip

# Tek dosyalık exe'de veri dosyaları geçici açılma klasöründe (sys._MEIPASS) durur.
_BUNDLE_DIR = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parents[1]))
OUI_FILE = _BUNDLE_DIR / "oui.tsv"
PREFIX_LENGTHS = (9, 7, 6)
SHORT_WORD_LENGTH = 3

TYPE_LABELS = {
    "SELF": "Bu bilgisayar",
    "ROUTER": "Modem / Router",
    "PHONE": "Telefon / Tablet",
    "COMPUTER": "Bilgisayar",
    "TV": "TV / Medya oynatıcı",
    "SPEAKER": "Hoparlör",
    "PRINTER": "Yazıcı",
    "CAMERA": "Kamera",
    "IOT": "Akıllı ev / IoT",
    "NAS": "Ağ depolama (NAS)",
    "CONSOLE": "Oyun konsolu",
    "UNKNOWN": "Bilinmeyen cihaz",
}


class OuiDb:
    """MAC önekinden üretici; küçük bloklar (9 ve 7 hane) büyük bloğun içinden ayrıldığı için önce aranır."""

    def __init__(self, vendors: dict[str, str]):
        self.vendors = vendors

    @classmethod
    def parse(cls, lines) -> "OuiDb":
        vendors = {}
        for line in lines:
            prefix, sep, vendor = line.rstrip("\n").partition("\t")
            if sep and len(prefix) in PREFIX_LENGTHS:
                vendors[prefix] = vendor.strip()
        return cls(vendors)

    @classmethod
    def load(cls, path: Path = OUI_FILE) -> "OuiDb":
        with open(path, encoding="utf-8") as source:
            return cls.parse(source)

    def vendor_of(self, mac: str) -> str | None:
        if is_randomized_mac(mac):
            return None
        hex_text = mac.replace(":", "").upper()
        for length in PREFIX_LENGTHS:
            vendor = self.vendors.get(hex_text[:length])
            if vendor:
                return vendor
        return None


@dataclass
class UpnpInfo:
    friendly_name: str | None = None
    manufacturer: str | None = None
    model_name: str | None = None
    model_description: str | None = None
    device_type: str | None = None
    server: str | None = None


@dataclass
class DeviceFacts:
    ip: int
    mac: str | None = None
    mac_source: str | None = None
    vendor: str | None = None
    netbios_name: str | None = None
    netbios_group: str | None = None
    mdns_hostnames: list[str] = field(default_factory=list)
    mdns_services: list[str] = field(default_factory=list)
    mdns_instances: list[str] = field(default_factory=list)
    mdns_txt: dict[str, str] = field(default_factory=dict)
    reverse_dns: str | None = None
    upnp: UpnpInfo | None = None
    is_self: bool = False
    is_gateway: bool = False
    self_name: str | None = None
    open_ports: set[int] | None = None

    @property
    def randomized_mac(self) -> bool:
        return self.mac is not None and is_randomized_mac(self.mac)


@dataclass
class Device:
    facts: DeviceFacts
    name: str
    type: str
    reason: str

    @property
    def ip(self) -> int:
        return self.facts.ip

    @property
    def type_label(self) -> str:
        return TYPE_LABELS[self.type]


class _Clues:
    def __init__(self, facts: DeviceFacts):
        self.facts = facts
        self.vendor = (facts.vendor or "").lower()
        self.services = {s.lower() for s in facts.mdns_services}
        upnp = facts.upnp or UpnpInfo()
        parts = facts.mdns_hostnames + facts.mdns_instances + [
            facts.netbios_name, facts.reverse_dns, upnp.friendly_name, upnp.model_name, upnp.model_description,
            facts.mdns_txt.get("md"), facts.mdns_txt.get("model"), facts.mdns_txt.get("fn"), facts.mdns_txt.get("ty"), upnp.server,
        ]
        self.names = " ".join(p for p in parts if p).lower()
        self.upnp_type = (upnp.device_type or "").lower()
        self.ports = facts.open_ports or set()

    def vendor_is(self, *words):
        return any(w in self.vendor for w in words)

    def name_has(self, *words):
        """Kısa sözcükler ("tv", "nas") yalnızca tam sözcük olarak eşleşir."""
        for word in words:
            if len(word) <= SHORT_WORD_LENGTH and word.isalnum():
                if re.search(rf"(^|[^a-z0-9]){word}([^a-z0-9]|$)", self.names):
                    return True
            elif word in self.names:
                return True
        return False

    def service(self, *types):
        return any(t in self.services for t in types)

    def port(self, *numbers):
        return any(n in self.ports for n in numbers)


RULES = [
    ("SELF", "Taramayı yapan cihaz", lambda c: c.facts.is_self),
    ("ROUTER", "Ağ geçidi adresi", lambda c: c.facts.is_gateway),
    ("ROUTER", "Ağ cihazı üreticisi veya erişim noktası adı", lambda c:
        c.vendor_is("routerboard", "mikrotik", "ubiquiti", "ruckus", "aruba", "cambium", "zyxel", "netgear")
        or c.name_has("ap", "wap", "repeater", "extender", "mesh", "access point", "mikrotik", "unifi")
        or "internetgatewaydevice" in c.upnp_type or "wlanaccesspoint" in c.upnp_type),
    ("PRINTER", "Yazıcı hizmeti duyuruyor", lambda c:
        c.service("_ipp._tcp", "_ipps._tcp", "_printer._tcp", "_pdl-datastream._tcp") or c.port(9100, 631, 515)
        or "printer" in c.upnp_type),
    ("CAMERA", "Kamera üreticisi veya yayın portu", lambda c:
        c.vendor_is("hikvision", "dahua", "ezviz", "reolink", "foscam", "imou", "axis comm", "uniview")
        or c.port(554, 8554, 37777) or c.name_has("camera", "kamera", "ipcam", "esp32-cam", "esp32cam")
        # ESP32-CAM örnek kamera sunucusu görüntü akışını 81'de verir.
        or (c.vendor_is("espressif") and c.port(81))),
    ("TV", "Yayın (cast) / TV hizmeti duyuruyor", lambda c:
        c.service("_googlecast._tcp", "_androidtvremote2._tcp", "_amzn-wplay._tcp", "_viziocast._tcp", "_nvstream._tcp")
        or c.port(8008, 8009, 6466, 6467) or "mediarenderer" in c.upnp_type
        or c.name_has("tv", "chromecast", "bravia", "fire tv", "roku", "apple tv", "appletv", "shield")),
    ("CONSOLE", "Oyun konsolu üreticisi", lambda c:
        c.vendor_is("sony interactive", "nintendo") or c.service("_xbox._tcp", "_psn._tcp") or c.name_has("playstation", "xbox", "nintendo")),
    ("SPEAKER", "Ses yayını hizmeti", lambda c:
        c.vendor_is("sonos", "bose", "harman", "bang & olufsen") or c.service("_sonos._tcp") or c.port(1400)
        or (c.service("_raop._tcp", "_spotify-connect._tcp") and not c.service("_airplay._tcp"))),
    ("NAS", "Ağ depolama üreticisi", lambda c: c.vendor_is("synology", "qnap", "western digital", "buffalo") or c.name_has("nas", "diskstation")),
    ("IOT", "Mikrodenetleyici / akıllı ev imzası", lambda c:
        c.vendor_is("espressif", "tuya", "shelly", "sonoff", "itead", "yeelink", "philips lighting", "signify", "lifx", "broadlink", "tasmota")
        or c.service("_esphomelib._tcp", "_arduino._tcp", "_miio._udp", "_hue._tcp", "_hap._tcp", "_matter._tcp", "_mqtt._tcp")
        or c.port(6053, 55443, 1883)
        or c.name_has("esp32", "esp8266", "esp-", "yeelink", "yeelight", "tasmota", "shelly", "tuya", "rockrobo", "roborock", "dreame", "vacuum", "chuangmi", "lumi-")),
    ("PHONE", "Telefon / tablet adı veya hizmeti", lambda c:
        c.port(62078) or c.service("_apple-mobdev2._tcp", "_adb-tls-connect._tcp", "_companion-link._tcp")
        or c.name_has("iphone", "ipad", "android", "galaxy", "redmi", "xiaomi", "poco", "pixel", "oneplus", "huawei", "oppo", "realme", "vivo", "phone", "tablet")),
    ("COMPUTER", "Bilgisayar hizmeti veya adı", lambda c:
        c.facts.netbios_name is not None or c.service("_workstation._tcp", "_smb._tcp", "_afpovertcp._tcp", "_rfb._tcp", "_ssh._tcp")
        or c.port(3389, 445, 135, 5900)
        or c.name_has("desktop-", "laptop", "macbook", "imac", "-pc", "pc-", "windows", "ubuntu", "raspberry")),
    ("PHONE", "Rastgele MAC: telefonlar gizlilik için kullanır", lambda c: c.facts.randomized_mac),
    ("COMPUTER", "Bilgisayar kablosuz kartı üreticisi", lambda c:
        c.vendor_is("intel", "liteon", "azurewave", "hon hai", "realtek", "dell", "lenovo", "hewlett", "asustek", "micro-star", "gigabyte")),
    ("PHONE", "Telefon üreticisi", lambda c:
        c.vendor_is("apple", "samsung", "xiaomi", "huawei", "oppo", "vivo", "oneplus", "motorola", "google", "realme", "honor")),
]


def best_name(facts: DeviceFacts) -> str:
    """En açıklayıcı ad: kullanıcı dostu adlar önce, adres en son."""
    if facts.is_self:
        return f"Bu bilgisayar ({facts.self_name})" if facts.self_name else "Bu bilgisayar"
    upnp = facts.upnp or UpnpInfo()
    reverse = facts.reverse_dns.split(".")[0] if facts.reverse_dns else None
    if reverse and mac_from_router_placeholder(reverse):
        reverse = None
    candidates = [
        facts.mdns_txt.get("fn"), upnp.friendly_name, next(iter(facts.mdns_instances), None), facts.netbios_name,
        next(iter(facts.mdns_hostnames), None), reverse, upnp.model_name, facts.mdns_txt.get("md") or facts.mdns_txt.get("model"),
    ]
    for candidate in candidates:
        if candidate and candidate.strip() and parse_ip(candidate.strip()) is None:
            return candidate.strip()
    if facts.is_gateway:
        return "Modem"
    return facts.vendor or format_ip(facts.ip)


def classify(facts: DeviceFacts) -> Device:
    clues = _Clues(facts)
    for device_type, reason, matches in RULES:
        if matches(clues):
            return Device(facts, best_name(facts), device_type, reason)
    return Device(facts, best_name(facts), "UNKNOWN", "Yeterli ipucu yok")


def with_open_ports(device: Device, ports: set[int]) -> Device:
    """Açık portlar türü netleştirebilir (ör. 554 -> kamera); cihaz yeniden sınıflandırılır."""
    return classify(replace(device.facts, open_ports=ports))
