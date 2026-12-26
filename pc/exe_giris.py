"""PyInstaller giriş noktası: paket göreli içe aktarmalarla yazıldığı için doğrudan __main__.py verilemiyor."""
import sys

from agtarayici.cli import main

if __name__ == "__main__":
    sys.exit(main())
