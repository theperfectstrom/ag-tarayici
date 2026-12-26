"""IEEE OUI kayıtlarını "ÖNEK<TAB>Üretici" biçiminde küçük bir listeye çevirir.

Kullanım: py -3 araclar/oui_derle.py oui.csv mam.csv oui36.csv
(https://standards-oui.ieee.org/ altındaki MA-L, MA-M ve MA-S listeleri)
Önekler 6 (MA-L), 7 (MA-M) veya 9 (MA-S) onaltılık hanedir; arama en uzun önekten başlar.
Çıktı hem Android varlıklarına hem PC sürümüne yazılır; ikisi aynı listeyi kullanır.
"""
import csv
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TARGETS = [
    ROOT / "android/app/src/main/assets/oui.tsv",
    ROOT / "pc/oui.tsv",
]
# Şirket türü ekleri listeyi şişirir, ekranda da gereksizdir.
SUFFIX = re.compile(
    r"[,.]?\s+(co\.?,?\s*ltd\.?|corporation|corp\.?|inc\.?|ltd\.?|limited|llc|gmbh|"
    r"s\.?a\.?|b\.?v\.?|ag|oy|ab|s\.?r\.?l\.?|pte\.?|pty\.?|company|co\.)\s*$",
    re.IGNORECASE,
)
MAX_VENDOR_LENGTH = 40
PREFIX_LENGTHS = {"MA-L": 6, "MA-M": 7, "MA-S": 9}


def short_vendor(name: str) -> str:
    text = " ".join(name.split())
    previous = None
    while previous != text:
        previous = text
        text = SUFFIX.sub("", text).strip(" ,.")
    return text[:MAX_VENDOR_LENGTH]


def main() -> None:
    if len(sys.argv) < 2:
        sys.exit("Kullanım: py -3 araclar/oui_derle.py oui.csv [mam.csv oui36.csv]")
    rows = {}
    for path in sys.argv[1:]:
        with open(path, encoding="utf-8", newline="") as source:
            for row in csv.DictReader(source):
                prefix = row["Assignment"].strip().upper()
                length = PREFIX_LENGTHS.get(row["Registry"])
                if length is None or not re.fullmatch(rf"[0-9A-F]{{{length}}}", prefix):
                    continue
                vendor = short_vendor(row["Organization Name"])
                # Alt bloklara bölünmüş MA-L önekleri: asıl sahibi MA-M/MA-S kaydındadır.
                if vendor and vendor != "IEEE Registration Authority":
                    rows[prefix] = vendor
    lines = "".join(f"{prefix}\t{rows[prefix]}\n" for prefix in sorted(rows))
    for target in TARGETS:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(lines, encoding="utf-8", newline="\n")
        print(f"{target}: {len(rows)} kayıt")


if __name__ == "__main__":
    main()
