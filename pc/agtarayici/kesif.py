"""Ağ keşfi: TCP yoklama, komşu (ARP) tablosu, NetBIOS, SSDP/UPnP, mDNS, modem DNS'i ve port taraması."""
from __future__ import annotations

import asyncio
import json
import platform
import socket
import subprocess
import time
import urllib.parse
from dataclasses import dataclass

from . import ag, protokol
from .siniflandir import Device, DeviceFacts, OuiDb, UpnpInfo, classify

# Yoklamada denenen portlar: web, SSH, Windows paylaşımı, iPhone eşitleme, RTSP kamera, Chromecast, MQTT.
PROBE_PORTS = (80, 443, 22, 445, 139, 62078, 8080, 554, 8008, 1883, 7000, 5353)
PROBE_TIMEOUT_S = 0.6
PARALLEL_SOCKETS = 512
NETBIOS_LISTEN_S = 3.0
SSDP_LISTEN_S = 3.5
MDNS_LISTEN_S = 3.5
REVERSE_DNS_TIMEOUT_S = 2.0
HTTP_TIMEOUT_S = 2.0
MAX_HTTP_BYTES = 64 * 1024
POWERSHELL_TIMEOUT_S = 20
MDNS_ADDRESS = ("224.0.0.251", 5353)
SSDP_ADDRESS = ("239.255.255.250", 1900)
QUESTIONS_PER_PACKET = 8
# Windows komşu durumları: bunlar cihazın yakın zamanda yanıt verdiğini gösterir.
LIVE_NEIGHBOR_STATES = {"Reachable", "Stale", "Delay", "Probe", "Permanent"}

COMMON_SERVICES = [
    "_http._tcp", "_googlecast._tcp", "_airplay._tcp", "_raop._tcp", "_ipp._tcp", "_ipps._tcp", "_printer._tcp",
    "_pdl-datastream._tcp", "_scanner._tcp", "_uscan._tcp", "_smb._tcp", "_afpovertcp._tcp", "_workstation._tcp",
    "_device-info._tcp", "_companion-link._tcp", "_hap._tcp", "_homekit._tcp", "_spotify-connect._tcp",
    "_esphomelib._tcp", "_arduino._tcp", "_androidtvremote2._tcp", "_amzn-wplay._tcp", "_sleep-proxy._udp",
    "_ssh._tcp", "_sftp-ssh._tcp", "_rfb._tcp", "_miio._udp", "_hue._tcp", "_matter._tcp", "_matterc._udp",
    "_adb-tls-connect._tcp", "_mqtt._tcp", "_home-assistant._tcp", "_sonos._tcp", "_daap._tcp", "_dlna._tcp",
    "_nvstream._tcp", "_xbox._tcp", "_psn._tcp", "_apple-mobdev2._tcp", "_rdlink._tcp", "_viziocast._tcp",
]

COMMON_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "HTTP", 81: "HTTP", 110: "POP3", 111: "RPC",
    135: "Windows RPC", 139: "NetBIOS", 143: "IMAP", 443: "HTTPS", 445: "Windows paylaşımı (SMB)", 515: "Yazıcı (LPD)",
    548: "Apple paylaşımı (AFP)", 554: "Kamera yayını (RTSP)", 631: "Yazıcı (IPP)", 1400: "Sonos", 1883: "MQTT",
    2049: "NFS", 3000: "Web uygulaması", 3306: "MySQL", 3389: "Uzak masaüstü (RDP)", 5000: "UPnP / Web",
    5001: "Web (HTTPS)", 5432: "PostgreSQL", 5555: "Android ADB", 5900: "VNC", 6053: "ESPHome",
    6466: "Android TV kumanda", 6467: "Android TV eşleme", 7000: "AirPlay", 8000: "Web", 8008: "Chromecast",
    8009: "Chromecast", 8080: "Web (alternatif)", 8081: "Web", 8123: "Home Assistant", 8443: "Web (HTTPS)",
    8554: "RTSP", 8883: "MQTT (TLS)", 8888: "Web", 9000: "Web", 9100: "Yazıcı (RAW)", 32400: "Plex",
    37777: "Dahua kamera", 49152: "UPnP", 55443: "Yeelight", 62078: "iPhone eşitleme",
}
HTTP_PORTS = {80, 81, 3000, 5000, 8000, 8008, 8080, 8081, 8123, 8888, 9000, 49152, 32400}
TEXT_BANNER_PORTS = {21, 22, 23, 25, 110, 143}
MAX_BANNER_LENGTH = 120


# --- TCP yoklama ---

async def _tcp_answers(host: str, port: int, limit: asyncio.Semaphore) -> bool:
    async with limit:
        try:
            _, writer = await asyncio.wait_for(asyncio.open_connection(host, port), PROBE_TIMEOUT_S)
            writer.close()
            return True
        except ConnectionRefusedError:
            return True  # Cihaz var, yalnızca port kapalı.
        except (OSError, asyncio.TimeoutError):
            return False


async def _probe_all(addresses: list[int], on_progress) -> set[int]:
    limit = asyncio.Semaphore(PARALLEL_SOCKETS)
    done = 0

    async def probe(address: int) -> int | None:
        nonlocal done
        host = ag.format_ip(address)
        results = await asyncio.gather(*(_tcp_answers(host, port, limit) for port in PROBE_PORTS))
        done += 1
        on_progress(done / len(addresses))
        return address if any(results) else None

    found = await asyncio.gather(*(probe(a) for a in addresses))
    return {a for a in found if a is not None}


# --- Komşu tablosu ---

def read_neighbors() -> tuple[dict[int, str], str]:
    """Windows komşu tablosu (durumuyla); olmazsa `arp -a`."""
    command = "Get-NetNeighbor -AddressFamily IPv4 | Select-Object IPAddress, LinkLayerAddress, @{n='State';e={[string]$_.State}} | ConvertTo-Json -Compress"
    try:
        result = subprocess.run(["powershell", "-NoProfile", "-Command", command],
                                capture_output=True, text=True, timeout=POWERSHELL_TIMEOUT_S, check=False)
        if result.returncode == 0 and result.stdout.strip():
            return parse_neighbors_json(result.stdout), "Get-NetNeighbor"
    except (OSError, subprocess.TimeoutExpired):
        pass  # aşağıdaki arp -a yedeği denenir
    return ag.read_arp_table(), "arp -a"


def parse_neighbors_json(text: str) -> dict[int, str]:
    data = json.loads(text)
    entries = {}
    for entry in data if isinstance(data, list) else [data]:
        address = ag.parse_ip(str(entry.get("IPAddress") or ""))
        mac = ag.normalize_mac(str(entry.get("LinkLayerAddress") or ""))
        if address is None or mac is None or ag.is_multicast_mac(mac) or entry.get("State") not in LIVE_NEIGHBOR_STATES:
            continue
        entries[address] = mac
    return entries


# --- UDP tabanlı keşifler (engelleyici; ayrı iş parçacığında çalışır) ---

def _receive_until(sock: socket.socket, deadline: float, handle) -> None:
    while (remaining := deadline - time.monotonic()) > 0:
        sock.settimeout(remaining)
        try:
            data, (host, _) = sock.recvfrom(9000)
        except socket.timeout:
            return
        except ConnectionResetError:
            continue  # Windows: kapalı porttan gelen ICMP, soketi kapatmaz.
        address = ag.parse_ip(host)
        if address is not None:
            handle(address, data)


def netbios_sweep(addresses: list[int]) -> dict[int, protokol.NodeStatus]:
    found: dict[int, protokol.NodeStatus] = {}
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        for index, address in enumerate(addresses):
            try:
                sock.sendto(protokol.netbios_request(index), (ag.format_ip(address), protokol.NETBIOS_PORT))
            except OSError:
                continue

        def handle(address, data):
            status = protokol.parse_netbios(data)
            if status:
                found[address] = status

        _receive_until(sock, time.monotonic() + NETBIOS_LISTEN_S, handle)
    return found


def ssdp_discover() -> dict[int, dict[str, str]]:
    found: dict[int, dict[str, str]] = {}
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
        for _ in range(2):
            sock.sendto(protokol.ssdp_search(2), SSDP_ADDRESS)

        def handle(address, data):
            headers = protokol.parse_ssdp(data.decode("utf-8", "replace"))
            if headers and (address not in found or (not found[address].get("location") and headers.get("location"))):
                found[address] = headers

        _receive_until(sock, time.monotonic() + SSDP_LISTEN_S, handle)
    return found


@dataclass
class MdnsInfo:
    hostnames: list[str]
    services: list[str]
    instances: list[str]
    txt: dict[str, str]


def _host_label(name: str) -> str | None:
    label = name.rstrip(".").removesuffix(".local")
    return label if label and not label.startswith("_") else None


def absorb_mdns(info: MdnsInfo, records: list[protokol.Record]) -> list[str]:
    """Yanıttaki kayıtları gönderen cihaza yazar; hizmet listesinde yeni görülen türleri döndürür."""
    new_types = []
    for record in records:
        if record.type == protokol.TYPE_A or record.type == protokol.TYPE_SRV:
            label = _host_label(record.name if record.type == protokol.TYPE_A else record.target or "")
            if label and label not in info.hostnames:
                info.hostnames.append(label)
        elif record.type == protokol.TYPE_TXT:
            for key, value in record.txt.items():
                info.txt.setdefault(key, value)
        elif record.type == protokol.TYPE_PTR and record.target:
            if record.name.lower().endswith(".in-addr.arpa"):
                label = _host_label(record.target)
                if label and label not in info.hostnames:
                    info.hostnames.append(label)
            elif record.name.lower() == "_services._dns-sd._udp.local":
                new_types.append(record.target)
            elif record.name.startswith("_"):
                service = record.name.removesuffix(".local")
                if service not in info.services:
                    info.services.append(service)
                instance = record.target.removesuffix(".local").removesuffix("." + service)
                if instance and instance != record.target and instance not in info.instances:
                    info.instances.append(instance)
    return new_types


def mdns_discover(addresses: list[int]) -> dict[int, MdnsInfo]:
    """5353 dışı porttan sorgu: cihazlar yanıtı doğrudan bize yollar, sistemin mDNS hizmetiyle çakışma olmaz."""
    found: dict[int, MdnsInfo] = {}
    queried = {s + ".local" for s in COMMON_SERVICES}
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 255)

        def send(questions: list[str]) -> None:
            for i in range(0, len(questions), QUESTIONS_PER_PACKET):
                sock.sendto(protokol.dns_query(0, questions[i:i + QUESTIONS_PER_PACKET], protokol.TYPE_PTR, True), MDNS_ADDRESS)

        send(["_services._dns-sd._udp.local"] + sorted(queried))
        send([ag.reverse_name(a) for a in addresses])

        def handle(address, data):
            info = found.setdefault(address, MdnsInfo([], [], [], {}))
            new_types = [t for t in absorb_mdns(info, protokol.parse_records(data)) if t not in queried]
            queried.update(new_types)
            if new_types:
                send(new_types)

        _receive_until(sock, time.monotonic() + MDNS_LISTEN_S, handle)
    return {a: i for a, i in found.items() if i.hostnames or i.services}


def reverse_dns(server: int, addresses: list[int]) -> dict[int, str]:
    """Modem, DHCP ile adres verdiği cihazların adlarını kendi DNS'inde tutar; sorgu doğrudan modeme gider."""
    pending: dict[int, int] = {}
    names: dict[int, str] = {}
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        for index, address in enumerate(addresses, start=1):
            pending[index] = address
            sock.sendto(protokol.dns_query(index, [ag.reverse_name(address)], protokol.TYPE_PTR, False), (ag.format_ip(server), 53))

        def handle(_source, data):
            address = pending.pop(protokol.transaction_id(data) or -1, None)
            if address is None:
                return
            for record in protokol.parse_records(data):
                if record.type == protokol.TYPE_PTR and record.target:
                    names[address] = record.target.rstrip(".")
                    return

        _receive_until(sock, time.monotonic() + REVERSE_DNS_TIMEOUT_S, handle)
    return names


# --- HTTP ---

def http_get(host: str, port: int, path: str = "/", timeout: float = HTTP_TIMEOUT_S) -> protokol.HttpResponse | None:
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.sendall(f"GET {path} HTTP/1.0\r\nHost: {host}:{port}\r\nUser-Agent: AgTarayici/1.0\r\nConnection: close\r\n\r\n".encode("ascii"))
            chunks = []
            size = 0
            while size < MAX_HTTP_BYTES:
                try:
                    chunk = sock.recv(4096)
                except socket.timeout:
                    break
                if not chunk:
                    break
                chunks.append(chunk)
                size += len(chunk)
        return protokol.parse_http(b"".join(chunks)[:MAX_HTTP_BYTES].decode("utf-8", "replace"))
    except OSError:
        return None


def upnp_description(address: int, headers: dict[str, str]) -> UpnpInfo:
    """Açıklama XML'i yalnızca duyuruyu gönderen cihazdan alınır; başka adrese yönlendirme izlenmez."""
    info = UpnpInfo(server=headers.get("server"))
    location = headers.get("location")
    if not location:
        return info
    url = urllib.parse.urlparse(location)
    if url.scheme != "http" or ag.parse_ip(url.hostname or "") != address:
        return info
    response = http_get(url.hostname, url.port or 80, url.path or "/")
    if response is None or response.status != 200:
        return info
    body = response.body
    return UpnpInfo(protokol.xml_tag(body, "friendlyName"), protokol.xml_tag(body, "manufacturer"),
                    protokol.xml_tag(body, "modelName"), protokol.xml_tag(body, "modelDescription"),
                    protokol.xml_tag(body, "deviceType"), headers.get("server"))


# --- Tam tarama ---

@dataclass
class ScanResult:
    devices: list[Device]
    neighbor_source: str
    duration_s: float


async def scan(network: ag.LocalNetwork, oui: OuiDb, on_progress=lambda phase, fraction: None) -> ScanResult:
    started = time.monotonic()
    addresses = ag.hosts(network.address, network.prefix)
    on_progress("Cihazlar aranıyor", 0.0)
    netbios_task = asyncio.create_task(asyncio.to_thread(netbios_sweep, addresses))
    ssdp_task = asyncio.create_task(asyncio.to_thread(ssdp_discover))
    alive = await _probe_all(addresses, lambda f: on_progress("Cihazlar aranıyor", 0.8 * f))

    on_progress("Adlar ve hizmetler soruluyor", 0.8)
    neighbors, neighbor_source = await asyncio.to_thread(read_neighbors)
    netbios = await netbios_task
    announcements = {a: h for a, h in (await ssdp_task).items() if ag.same_subnet(a, network.address, network.prefix)}
    present = set(alive) | set(netbios) | set(announcements) | {network.address}
    present |= {a for a in neighbors if ag.same_subnet(a, network.address, network.prefix) and a in addresses}
    if network.gateway is not None:
        present.add(network.gateway)
    ordered = sorted(present)

    mdns_task = asyncio.to_thread(mdns_discover, ordered)
    reverse_task = asyncio.to_thread(reverse_dns, network.gateway, ordered) if network.gateway is not None else asyncio.sleep(0, {})
    upnp_tasks = [asyncio.to_thread(upnp_description, a, h) for a, h in announcements.items()]
    mdns, names, *upnp_list = await asyncio.gather(mdns_task, reverse_task, *upnp_tasks)
    upnp = dict(zip(announcements, upnp_list))
    on_progress("Sonuçlar birleştiriliyor", 0.98)

    self_name = platform.node()
    devices = []
    for address in ordered:
        node = netbios.get(address)
        router_mac = ag.mac_from_router_placeholder(names[address]) if address in names else None
        if address in neighbors:
            mac, source = neighbors[address], neighbor_source
        elif node and node.mac:
            mac, source = node.mac, "NetBIOS"
        elif router_mac:
            mac, source = router_mac, "Modem DNS adı"
        else:
            mac, source = None, None
        info = mdns.get(address)
        facts = DeviceFacts(
            ip=address, mac=mac, mac_source=source, vendor=oui.vendor_of(mac) if mac else None,
            netbios_name=node.name if node else None, netbios_group=node.group if node else None,
            mdns_hostnames=info.hostnames if info else [], mdns_services=info.services if info else [],
            mdns_instances=info.instances if info else [], mdns_txt=info.txt if info else {},
            reverse_dns=names.get(address), upnp=upnp.get(address),
            is_self=address == network.address, is_gateway=address == network.gateway, self_name=self_name,
        )
        devices.append(classify(facts))
    return ScanResult(devices, neighbor_source, time.monotonic() - started)


# --- Port taraması ---

@dataclass
class OpenPort:
    port: int
    service: str
    banner: str | None


async def _port_open(host: str, port: int, limit: asyncio.Semaphore) -> bool:
    async with limit:
        try:
            _, writer = await asyncio.wait_for(asyncio.open_connection(host, port), 0.8)
            writer.close()
            return True
        except (OSError, asyncio.TimeoutError):
            return False


def _text_banner(host: str, port: int) -> str | None:
    try:
        with socket.create_connection((host, port), timeout=1.2) as sock:
            sock.settimeout(1.2)
            line = sock.recv(512).decode("latin-1", "replace").splitlines()
            return line[0].strip()[:MAX_BANNER_LENGTH] if line else None
    except OSError:
        return None


def banner(host: str, port: int) -> str | None:
    if port in HTTP_PORTS:
        response = http_get(host, port, timeout=1.5)
        if response is None:
            return None
        parts = [f"HTTP {response.status}"]
        if response.headers.get("server"):
            parts.append(f"Sunucu: {response.headers['server']}")
        if response.title:
            parts.append(f"Başlık: {response.title}")
        return " · ".join(parts)[:MAX_BANNER_LENGTH]
    if port in TEXT_BANNER_PORTS:
        return _text_banner(host, port)
    return None


async def scan_ports(address: int) -> list[OpenPort]:
    host = ag.format_ip(address)
    limit = asyncio.Semaphore(64)
    ports = sorted(COMMON_PORTS)
    states = await asyncio.gather(*(_port_open(host, p, limit) for p in ports))
    open_ports = [p for p, is_open in zip(ports, states) if is_open]
    banners = await asyncio.gather(*(asyncio.to_thread(banner, host, p) for p in open_ports))
    return [OpenPort(p, COMMON_PORTS[p], b) for p, b in zip(open_ports, banners)]
