"""DNS/mDNS, NetBIOS, SSDP paketleri ve basit HTTP: kodlama ve çözme (ağ erişimi yok, test edilebilir)."""
from __future__ import annotations

import html
import re
import struct
from dataclasses import dataclass, field

TYPE_A = 1
TYPE_PTR = 12
TYPE_TXT = 16
TYPE_SRV = 33
CLASS_IN = 1
# mDNS "unicast yanıt" biti: yanıt 5353 yerine bizim portumuza doğrudan gelsin.
CLASS_UNICAST_RESPONSE = 0x8000
MAX_POINTER_JUMPS = 32
MAX_RECORDS = 256


@dataclass(frozen=True)
class Record:
    name: str
    type: int
    address: int | None = None
    target: str | None = None
    port: int | None = None
    txt: dict[str, str] = field(default_factory=dict)


class DnsError(ValueError):
    pass


def dns_query(transaction: int, questions: list[str], qtype: int, unicast_response: bool) -> bytes:
    flags = 0 if unicast_response else 0x0100
    out = bytearray(struct.pack(">HHHHHH", transaction, flags, len(questions), 0, 0, 0))
    qclass = CLASS_IN | CLASS_UNICAST_RESPONSE if unicast_response else CLASS_IN
    for question in questions:
        out += encode_name(question)
        out += struct.pack(">HH", qtype, qclass)
    return bytes(out)


def encode_name(name: str) -> bytes:
    out = bytearray()
    for label in name.rstrip(".").split("."):
        raw = label.encode("utf-8")
        if not 1 <= len(raw) <= 63:
            raise DnsError(f"geçersiz DNS etiketi: {label}")
        out.append(len(raw))
        out += raw
    out.append(0)
    return bytes(out)


def transaction_id(packet: bytes) -> int | None:
    return struct.unpack_from(">H", packet)[0] if len(packet) >= 12 else None


def read_name(data: bytes, start: int) -> tuple[str, int]:
    labels: list[str] = []
    offset = start
    end = -1
    jumps = 0
    while True:
        size = data[offset]
        if size == 0:
            return ".".join(labels), end if end >= 0 else offset + 1
        if size & 0xC0 == 0xC0:
            jumps += 1
            if jumps > MAX_POINTER_JUMPS:
                raise DnsError("işaretçi döngüsü")
            if end < 0:
                end = offset + 2
            offset = ((size & 0x3F) << 8) | data[offset + 1]
            continue
        if size > 63:
            raise DnsError("geçersiz etiket")
        labels.append(data[offset + 1:offset + 1 + size].decode("utf-8", "replace"))
        offset += size + 1


def parse_txt(data: bytes) -> dict[str, str]:
    entries: dict[str, str] = {}
    offset = 0
    while offset < len(data):
        size = data[offset]
        text = data[offset + 1:offset + 1 + size].decode("utf-8", "replace")
        key, sep, value = text.partition("=")
        if key:
            entries.setdefault(key.lower(), value if sep else "")
        offset += size + 1
    return entries


def parse_records(packet: bytes) -> list[Record]:
    """Yanıt, yetki ve ek bölümlerindeki kayıtlar; bozuk paket için boş liste."""
    try:
        return _parse_records(packet)
    except (IndexError, DnsError, struct.error):
        return []


def _parse_records(data: bytes) -> list[Record]:
    if len(data) < 12:
        return []
    _, _, questions, answers, authority, additional = struct.unpack_from(">HHHHHH", data)
    offset = 12
    for _ in range(questions):
        offset = read_name(data, offset)[1] + 4
    records: list[Record] = []
    for _ in range(min(answers + authority + additional, MAX_RECORDS)):
        name, offset = read_name(data, offset)
        rtype, _, _, length = struct.unpack_from(">HHIH", data, offset)
        start = offset + 10
        if start + length > len(data):
            raise DnsError("kayıt paket dışına taşıyor")
        body = data[start:start + length]
        if rtype == TYPE_A and length == 4:
            records.append(Record(name, rtype, address=struct.unpack(">I", body)[0]))
        elif rtype == TYPE_PTR:
            records.append(Record(name, rtype, target=read_name(data, start)[0]))
        elif rtype == TYPE_SRV:
            records.append(Record(name, rtype, target=read_name(data, start + 6)[0], port=struct.unpack_from(">H", data, start + 4)[0]))
        elif rtype == TYPE_TXT:
            records.append(Record(name, rtype, txt=parse_txt(body)))
        offset = start + length
    return records


# --- NetBIOS düğüm durumu (NBSTAT, UDP 137): Windows/NAS bilgisayar adı ve MAC ---

NETBIOS_PORT = 137
NBSTAT = 0x21


@dataclass(frozen=True)
class NodeStatus:
    name: str | None
    group: str | None
    mac: str | None


def netbios_request(transaction: int) -> bytes:
    # "*" ve 15 sıfırdan oluşan ad; her yarım bayt 'A'ya eklenerek kodlanır.
    raw = b"*" + b"\x00" * 15
    encoded = bytes(c for byte in raw for c in (ord("A") + (byte >> 4), ord("A") + (byte & 0x0F)))
    return struct.pack(">HHHHHH", transaction & 0xFFFF, 0, 1, 0, 0, 0) + b"\x20" + encoded + b"\x00" + struct.pack(">HH", NBSTAT, 1)


def parse_netbios(packet: bytes) -> NodeStatus | None:
    try:
        offset = 12
        if packet[offset] & 0xC0 == 0xC0:
            offset += 2
        else:
            while packet[offset] != 0:
                offset += packet[offset] + 1
            offset += 1
        rtype = struct.unpack_from(">H", packet, offset)[0]
        if rtype != NBSTAT:
            return None
        offset += 10
        count = packet[offset]
        offset += 1
        if offset + count * 18 > len(packet):
            return None
        name = group = None
        for index in range(count):
            entry = offset + index * 18
            text = packet[entry:entry + 15].decode("latin-1").strip().strip("\x00")
            suffix = packet[entry + 15]
            flags = struct.unpack_from(">H", packet, entry + 16)[0]
            if suffix == 0 and text:
                if flags & 0x8000:
                    group = group or text
                else:
                    name = name or text
        mac_offset = offset + count * 18
        mac = None
        if mac_offset + 6 <= len(packet):
            mac_bytes = packet[mac_offset:mac_offset + 6]
            if any(mac_bytes):
                mac = ":".join(f"{b:02X}" for b in mac_bytes)
        return NodeStatus(name, group, mac)
    except (IndexError, struct.error):
        return None


# --- SSDP / UPnP ---

def ssdp_search(wait_seconds: int) -> bytes:
    return (
        "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\n"
        f"MX: {wait_seconds}\r\nST: ssdp:all\r\n\r\n"
    ).encode("ascii")


def parse_headers(lines: list[str]) -> dict[str, str]:
    headers: dict[str, str] = {}
    for line in lines:
        key, sep, value = line.partition(":")
        if sep and key.strip():
            headers[key.strip().lower()] = value.strip()
    return headers


def parse_ssdp(text: str) -> dict[str, str] | None:
    lines = text.splitlines()
    if not lines or not (lines[0].startswith("HTTP/1.1 200") or lines[0].startswith("NOTIFY")):
        return None
    return parse_headers(lines[1:])


def xml_tag(xml: str, name: str) -> str | None:
    match = re.search(rf"<(?:\w+:)?{name}[^>]*>(.*?)</(?:\w+:)?{name}>", xml, re.S | re.I)
    if not match:
        return None
    value = clean_text(match.group(1))
    return value or None


def clean_text(text: str) -> str:
    return re.sub(r"\s+", " ", html.unescape(text)).strip()


@dataclass(frozen=True)
class HttpResponse:
    status: int
    headers: dict[str, str]
    body: str

    @property
    def title(self) -> str | None:
        match = re.search(r"<title[^>]*>(.*?)</title>", self.body, re.S | re.I)
        return clean_text(match.group(1)) or None if match else None


def parse_http(raw: str) -> HttpResponse | None:
    head, _, body = raw.partition("\r\n\r\n")
    if not body and "\n\n" in raw:
        head, _, body = raw.partition("\n\n")
    lines = head.splitlines()
    parts = lines[0].split(" ") if lines else []
    if len(parts) < 2 or not parts[0].startswith("HTTP/") or not parts[1].isdigit():
        return None
    return HttpResponse(int(parts[1]), parse_headers(lines[1:]), body)
