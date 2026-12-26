@echo off
rem Ag Tarayici: cift tiklayinca tarar. Secenekler icin: AgTarayici.cmd -h
cd /d "%~dp0"
py -3 -m agtarayici %*
if "%~1"=="" pause
