"""Ağ Tarayıcı (PC) komut satırı: py -3 -m agtarayici -h"""
from __future__ import annotations

import argparse
import asyncio
import json
import sys
import time

from . import ag, gecmis, kesif
from .siniflandir import OuiDb, TYPE_LABELS, with_open_ports

SERVICE_NAMES = {
    "_http._tcp": "Web arayüzü", "_googlecast._tcp": "Google Cast", "_airplay._tcp": "AirPlay", "_raop._tcp": "AirPlay ses",
    "_ipp._tcp": "Yazıcı (IPP)", "_printer._tcp": "Yazıcı", "_smb._tcp": "Dosya paylaşımı", "_workstation._tcp": "İş istasyonu",
    "_hap._tcp": "HomeKit", "_spotify-connect._tcp": "Spotify Connect", "_esphomelib._tcp": "ESPHome", "_arduino._tcp": "Arduino OTA",
    "_androidtvremote2._tcp": "Android TV kumanda", "_ssh._tcp": "SSH", "_miio._udp": "Xiaomi Mi Home",
    "_adb-tls-connect._tcp": "Kablosuz hata ayıklama", "_mqtt._tcp": "MQTT", "_home-assistant._tcp": "Home Assistant",
}


def progress(phase: str, fraction: float) -> None:
    sys.stderr.write(f"\r{phase}: %{fraction * 100:3.0f}   ")
    sys.stderr.flush()


def resolve_network(args) -> ag.LocalNetwork:
    if args.ag:
        return ag.network_from_cidr(args.ag, args.gw)
    network = ag.current_network()
    if network is None:
        raise SystemExit("Yerel ağ bulunamadı. Ağı elle verin: --ag 192.168.1.0/24 --gw 192.168.1.1")
    return network


def find_device(devices, selector: str):
    selector = selector.lower()
    for device in devices:
        if selector in (ag.format_ip(device.ip), (device.facts.mac or "").lower()):
            return device
    return None


def print_table(devices, keys: dict[int, str], known: dict[str, gecmis.KnownDevice], new_keys: set[str]) -> None:
    print(f"{'IP':<15} {'MAC':<17} {'Tür':<18} {'Ad':<28} Üretici")
    print("-" * 110)
    for device in devices:
        record = known.get(keys[device.ip])
        name = (record.label if record and record.label else device.name)[:28]
        mac = device.facts.mac or "-"
        vendor = device.facts.vendor or ("rastgele MAC" if device.facts.randomized_mac else "")
        marker = "  [YENİ]" if keys[device.ip] in new_keys else ""
        print(f"{ag.format_ip(device.ip):<15} {mac:<17} {TYPE_LABELS[device.type][:18]:<18} {name:<28} {vendor[:30]}{marker}")


def print_detail(device, record: gecmis.KnownDevice | None) -> None:
    facts = device.facts
    rows = [
        ("Ad", record.label if record and record.label else device.name),
        ("IP", ag.format_ip(device.ip)),
        ("MAC", f"{facts.mac} ({facts.mac_source})" if facts.mac else "bulunamadı"),
        ("Üretici", facts.vendor or ("rastgele (gizlilik) MAC" if facts.randomized_mac else "bilinmiyor")),
        ("Tür", f"{device.type_label} — {device.reason}"),
        ("NetBIOS", " / ".join(x for x in (facts.netbios_name, facts.netbios_group) if x) or None),
        ("mDNS adı", ", ".join(h + ".local" for h in facts.mdns_hostnames) or None),
        ("Yayınlanan ad", ", ".join(facts.mdns_instances) or None),
        ("Modem DNS adı", facts.reverse_dns),
        ("Hizmetler", ", ".join(SERVICE_NAMES.get(s, s) for s in facts.mdns_services) or None),
        ("Model", facts.mdns_txt.get("md") or facts.mdns_txt.get("model")),
    ]
    if facts.upnp:
        upnp = facts.upnp
        rows += [("UPnP adı", upnp.friendly_name), ("UPnP üretici", upnp.manufacturer), ("UPnP model", upnp.model_name), ("Sunucu", upnp.server)]
    if record:
        rows.append(("İlk görülme", time.strftime("%d.%m.%Y %H:%M", time.localtime(record.first_seen))))
    for label, value in rows:
        if value:
            print(f"  {label:<14} {value}")


def run_scan(args) -> int:
    network = resolve_network(args)
    oui = OuiDb.load()
    # JSON modunda bilgi satırı çıktıyı bozmasın diye hata akışına gider.
    info = sys.stderr if args.json else sys.stdout
    print(f"Ağ {network.subnet} · modem {ag.format_ip(network.gateway) if network.gateway else '-'} · bu bilgisayar {ag.format_ip(network.address)} ({network.interface})", file=info)
    result = asyncio.run(kesif.scan(network, oui, progress))
    sys.stderr.write("\r" + " " * 50 + "\r")
    try:
        known = gecmis.load(network.subnet)
    except OSError as error:
        print(f"UYARI: {error}. Geçmiş bu taramayla yeniden başlatılıyor.")
        known = []
    merged = gecmis.merge(known, result.devices, time.time())
    gecmis.save(network.subnet, merged.known)
    by_key = {k.key: k for k in merged.known}

    devices = result.devices
    if args.portlar:
        target = find_device(devices, args.portlar)
        if target is None:
            raise SystemExit(f"Bu taramada {args.portlar} bulunamadı.")
        ports = asyncio.run(kesif.scan_ports(target.ip))
        devices = [with_open_ports(d, {p.port for p in ports}) if d.ip == target.ip else d for d in devices]

    if args.json:
        print(json.dumps([{"ip": ag.format_ip(d.ip), "mac": d.facts.mac, "uretici": d.facts.vendor, "tur": d.type_label,
                           "ad": d.name, "yeni": merged.key_by_ip[d.ip] in merged.new_keys} for d in devices], ensure_ascii=False, indent=1))
        return 0

    with_mac = sum(1 for d in devices if d.facts.mac)
    print(f"{len(devices)} cihaz · {result.duration_s:.0f} sn · MAC: {with_mac}/{len(devices)} ({result.neighbor_source})\n")
    print_table(devices, merged.key_by_ip, by_key, merged.new_keys)
    if merged.new_keys:
        print(f"\nAğda {len(merged.new_keys)} YENİ cihaz görüldü. Tanımıyorsanız: --ayrinti <IP>")
    if merged.offline:
        print(f"\nŞu an görünmeyen ({len(merged.offline)}):")
        for record in merged.offline[:20]:
            seen = time.strftime("%d.%m %H:%M", time.localtime(record.last_seen))
            print(f"  {ag.format_ip(record.ip):<15} {(record.label or record.name)[:30]:<30} son görülme {seen}")
    if args.ayrinti:
        target = find_device(devices, args.ayrinti)
        if target is None:
            print(f"\n{args.ayrinti} bu taramada yok.")
        else:
            print(f"\nAyrıntı — {ag.format_ip(target.ip)}")
            print_detail(target, by_key.get(merged.key_by_ip[target.ip]))
    if args.portlar:
        target = find_device(devices, args.portlar)
        print(f"\nAçık portlar — {ag.format_ip(target.ip)} ({target.type_label}):")
        if not ports:
            print("  Yaygın portların hiçbiri açık değil (güvenlik duvarı olabilir).")
        for port in ports:
            print(f"  {port.port:>5}  {port.service:<24} {port.banner or ''}")
    return 0


def run_label(args) -> int:
    network = resolve_network(args)
    known = gecmis.load(network.subnet)
    selector, label = args.ad
    device = gecmis.set_label(known, selector, label)
    gecmis.save(network.subnet, known)
    print(f"{ag.format_ip(device.ip)}: ad {'kaldırıldı' if device.label is None else repr(device.label)}")
    return 0


def _opened_by_double_click(argv) -> bool:
    """Exe çift tıklanınca pencere sonuç görünmeden kapanmasın."""
    return getattr(sys, "frozen", False) and not (argv if argv is not None else sys.argv[1:])


def main(argv=None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    parser = argparse.ArgumentParser(prog="agtarayici", description="Yerel ağdaki cihazları bulur ve tanır.")
    parser.add_argument("--ag", help="taranacak ağ, ör. 192.168.1.0/24 (verilmezse otomatik)")
    parser.add_argument("--gw", help="ağ geçidi (modem) adresi, --ag ile birlikte")
    parser.add_argument("--ayrinti", metavar="IP", help="bir cihazın tüm bilgilerini göster")
    parser.add_argument("--portlar", metavar="IP", help="bir cihazda yaygın portları tara")
    parser.add_argument("--ad", nargs=2, metavar=("IP_VEYA_MAC", "AD"), help="cihaza kendi adını ver (boş \"\" kaldırır)")
    parser.add_argument("--json", action="store_true", help="sonucu JSON olarak yaz")
    args = parser.parse_args(argv)
    try:
        return run_label(args) if args.ad else run_scan(args)
    except (ValueError, KeyError, OSError) as error:
        print(f"HATA: {error}", file=sys.stderr)
        return 1
    finally:
        if _opened_by_double_click(argv):
            print()
            input("Çıkmak için Enter'a basın...")

