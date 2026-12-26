@echo off
rem Tek dosyalik exe uretir: dist\AgTarayici.exe (ilk kez: py -3 -m venv .derleme ^&^& .derleme\Scripts\python -m pip install pyinstaller)
cd /d "%~dp0"
.derleme\Scripts\python.exe -m PyInstaller --clean --noconfirm --onefile --console --name AgTarayici --add-data "oui.tsv;." exe_giris.py
