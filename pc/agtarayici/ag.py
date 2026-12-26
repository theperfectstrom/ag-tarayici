"""IPv4 yardımcıları, Windows'ta yerel ağ bilgisi ve ARP tablosu."""
from __future__ import annotations

import json
import re
import subprocess
from dataclasses import dataclass

# /22'den geniş ağlarda yalnızca kendi /24'ümüz taranır; binlerce adresi denemek dakikalar sürer.
WIDEST_SCANNED_PREFIX = 22
FALLBACK_PREFIX = 24
POWERSHELL_TIMEOUT_S = 20
ARP_TIMEOUT_S = 10
MAC_PATTERN = re.compile(r"^([0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}$")
ROUTER_PLACEHOLDER = re.compile(r"^unknown([0-9a-fA-F]{12})$")


def parse_ip(text: str) -> int | None:
    parts = text.strip().split(".")
    if len(parts) != 4:
        return None
    value = 0
    for part in parts:
        if not part.isdigit() or (len(part) > 1 and part[0] == "0") or int(part) > 255:
            return None
        value = (value << 8) | int(part)
    return value


def format_ip(value: int) -> str:
    return ".".join(str((value >> shift) & 0xFF) for shift in (24, 16, 8, 0))


def mask(prefix: int) -> int:
    return 0 if prefix == 0 else (0xFFFFFFFF << (32 - prefix)) & 0xFFFFFFFF


def scan_prefix(prefix: int) -> int:
    return FALLBACK_PREFIX if prefix < WIDEST_SCANNED_PREFIX else prefix


def hosts(address: int, prefix: int) -> list[int]:
    """Ağ ve yayın adresi hariç tüm konak adresleri (kendi adresimiz dahil)."""
    effective = scan_prefix(prefix)
    if effective >= 31:
        return [address]
    network = address & mask(effective)
    return [network + i for i in range(1, (1 << (32 - effective)) - 1)]


def subnet_text(address: int, prefix: int) -> str:
    effective = scan_prefix(prefix)
    return f"{format_ip(address & mask(effective))}/{effective}"


def same_subnet(a: int, b: int, prefix: int) -> bool:
    return (a & mask(prefix)) == (b & mask(prefix))


def reverse_name(value: int) -> str:
    return ".".join(str((value >> shift) & 0xFF) for shift in (0, 8, 16, 24)) + ".in-addr.arpa"


def normalize_mac(text: str) -> str | None:
    text = text.strip()
    if not MAC_PATTERN.match(text):
        return None
    mac = text.replace("-", ":").upper()
    return None if set(mac) <= {"0", ":"} else mac


def is_randomized_mac(mac: str) -> bool:
    """İlk baytın 2. biti: yerel yönetilen adres. Telefonlar gizlilik için rastgele MAC'i böyle işaretler."""
    return bool(int(mac[:2], 16) & 0x02)


def is_multicast_mac(mac: str) -> bool:
    return bool(int(mac[:2], 16) & 0x01)


def mac_from_router_placeholder(hostname: str) -> str | None:
    """Modemler adını bilmediği cihazı "unknown2418c615b7ef" gibi MAC'li bir adla kaydediyor."""
    match = ROUTER_PLACEHOLDER.match(hostname.split(".")[0])
    if not match:
        return None
    hex_text = match.group(1)
    return normalize_mac(":".join(hex_text[i:i + 2] for i in range(0, 12, 2)))


@dataclass(frozen=True)
class LocalNetwork:
    address: int
    prefix: int
    gateway: int | None
    interface: str

    @property
    def subnet(self) -> str:
        return subnet_text(self.address, self.prefix)


def current_network() -> LocalNetwork | None:
    """Varsayılan ağ geçidi olan ilk IPv4 arabirimi (Windows PowerShell üzerinden)."""
    command = (
        "Get-NetIPConfiguration | Where-Object { $_.IPv4DefaultGateway -and $_.NetAdapter.Status -eq 'Up' } | "
        "Select-Object InterfaceAlias, @{n='ip';e={@($_.IPv4Address)[0].IPAddress}}, "
        "@{n='prefix';e={@($_.IPv4Address)[0].PrefixLength}}, @{n='gw';e={@($_.IPv4DefaultGateway)[0].NextHop}} | "
        "ConvertTo-Json -Compress"
    )
    result = subprocess.run(
        ["powershell", "-NoProfile", "-Command", command],
        capture_output=True, text=True, timeout=POWERSHELL_TIMEOUT_S, check=False,
    )
    if result.returncode != 0 or not result.stdout.strip():
        return None
    data = json.loads(result.stdout)
    entries = data if isinstance(data, list) else [data]
    for entry in entries:
        address = parse_ip(str(entry.get("ip") or ""))
        if address is None:
            continue
        return LocalNetwork(address, int(entry["prefix"]), parse_ip(str(entry.get("gw") or "")), entry["InterfaceAlias"])
    return None


def network_from_cidr(cidr: str, gateway: str | None) -> LocalNetwork:
    """Komut satırından verilen ağ (ör. 192.168.1.0/24)."""
    address_text, _, prefix_text = cidr.partition("/")
    address = parse_ip(address_text)
    if address is None or not prefix_text.isdigit() or not 8 <= int(prefix_text) <= 30:
        raise ValueError(f"Geçersiz ağ: {cidr} (örnek: 192.168.1.0/24)")
    gateway_value = parse_ip(gateway) if gateway else None
    if gateway and gateway_value is None:
        raise ValueError(f"Geçersiz ağ geçidi: {gateway}")
    return LocalNetwork(address, int(prefix_text), gateway_value, "elle verildi")


def parse_arp_table(text: str) -> dict[int, str]:
    """`arp -a` çıktısı (dilden bağımsız: yalnızca IP ve MAC sütunlarına bakılır)."""
    entries: dict[int, str] = {}
    for line in text.splitlines():
        columns = line.split()
        if len(columns) < 2:
            continue
        address = parse_ip(columns[0])
        mac = normalize_mac(columns[1])
        if address is None or mac is None or is_multicast_mac(mac):
            continue
        entries[address] = mac
    return entries


def read_arp_table() -> dict[int, str]:
    result = subprocess.run(["arp", "-a"], capture_output=True, text=True, timeout=ARP_TIMEOUT_S, check=False)
    return parse_arp_table(result.stdout)
