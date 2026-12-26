"""Cihaz geçmişi: her ağ için görülen cihazlar, yeni cihaz tespiti, kullanıcı adları."""
from __future__ import annotations

import json
import os
import re
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path

from .ag import format_ip
from .siniflandir import Device

def _history_dir() -> Path:
    """Exe olarak çalışırken geçmiş, exe'nin yanına (ör. masaüstü) değil kullanıcı veri klasörüne yazılır."""
    if getattr(sys, "frozen", False):
        return Path(os.environ.get("LOCALAPPDATA", Path.home())) / "AgTarayici" / "gecmis"
    return Path(__file__).resolve().parents[1] / "gecmis"


HISTORY_DIR = _history_dir()
SELF_ID = "self"


@dataclass
class KnownDevice:
    key: str
    aliases: list[str]
    mac: str | None
    ip: int
    name: str
    vendor: str | None
    type: str
    first_seen: float
    last_seen: float
    label: str | None = None


@dataclass
class MergeResult:
    known: list[KnownDevice]
    key_by_ip: dict[int, str]
    new_keys: set[str] = field(default_factory=set)
    offline: list[KnownDevice] = field(default_factory=list)


def identifiers(device: Device) -> list[str]:
    """Kalıcı kimlikler; IP yalnızca başka kimlik yoksa kullanılır (DHCP adresi değiştirebilir)."""
    facts = device.facts
    if facts.is_self:
        return [SELF_ID]
    ids: list[str] = []
    if facts.mac:
        ids.append(f"mac:{facts.mac}")
    if facts.netbios_name:
        ids.append(f"nb:{facts.netbios_name.lower()}")
    ids += [f"host:{h.lower()}" for h in facts.mdns_hostnames]
    if facts.reverse_dns:
        ids.append(f"host:{facts.reverse_dns.split('.')[0].lower()}")
    if facts.upnp and facts.upnp.friendly_name:
        ids.append(f"upnp:{facts.upnp.friendly_name.lower()}")
    if not ids:
        ids.append(f"ip:{format_ip(device.ip)}")
    return list(dict.fromkeys(ids))


def merge(known: list[KnownDevice], scanned: list[Device], now: float) -> MergeResult:
    """Taramayı geçmişle birleştirir. İlk taramada (geçmiş boş) hiçbir cihaz "yeni" sayılmaz."""
    by_key = {k.key: k for k in known}
    first_scan = not known
    claimed: set[str] = set()
    result = MergeResult([], {})
    for device in scanned:
        ids = identifiers(device)
        # Bir kayıt bir taramada tek cihaza verilir; aynı adı paylaşan iki cihaz birleşmesin.
        previous = next((k for k in by_key.values() if k.key not in claimed and any(i in k.aliases for i in ids)), None)
        if previous:
            key = previous.key
        else:
            key = ids[0]
            if key in by_key or key in claimed:
                key = f"{key}@{format_ip(device.ip)}"
            if not first_scan:
                result.new_keys.add(key)
        claimed.add(key)
        result.key_by_ip[device.ip] = key
        by_key[key] = KnownDevice(
            key=key,
            aliases=sorted(set(previous.aliases if previous else []) | set(ids)),
            mac=device.facts.mac or (previous.mac if previous else None),
            ip=device.ip,
            name=device.name,
            vendor=device.facts.vendor or (previous.vendor if previous else None),
            type=device.type,
            first_seen=previous.first_seen if previous else now,
            last_seen=now,
            label=previous.label if previous else None,
        )
    result.known = sorted(by_key.values(), key=lambda k: k.ip)
    result.offline = sorted((k for k in by_key.values() if k.key not in claimed), key=lambda k: -k.last_seen)
    return result


def _file_for(network_id: str, directory: Path) -> Path:
    return directory / (re.sub(r"[^0-9A-Za-z]", "_", network_id) + ".json")


def load(network_id: str, directory: Path = HISTORY_DIR) -> list[KnownDevice]:
    path = _file_for(network_id, directory)
    if not path.exists():
        return []
    try:
        return [KnownDevice(**entry) for entry in json.loads(path.read_text(encoding="utf-8"))]
    except (json.JSONDecodeError, TypeError) as error:
        raise OSError(f"Geçmiş dosyası okunamadı: {path} ({error})") from error


def save(network_id: str, devices: list[KnownDevice], directory: Path = HISTORY_DIR) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    path = _file_for(network_id, directory)
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps([asdict(d) for d in devices], ensure_ascii=False, indent=1), encoding="utf-8")
    # Yarım yazılmış dosya geçmişi bozmasın diye önce geçici dosyaya yazılıp taşınır.
    os.replace(temporary, path)


def set_label(devices: list[KnownDevice], selector: str, label: str | None) -> KnownDevice:
    """Cihazı IP, MAC veya anahtarla bulup adını değiştirir; boş ad kaldırır."""
    selector_lower = selector.lower()
    for device in devices:
        if selector_lower in (format_ip(device.ip), (device.mac or "").lower(), device.key.lower()):
            device.label = (label or "").strip() or None
            return device
    raise KeyError(f"Geçmişte böyle bir cihaz yok: {selector}")
