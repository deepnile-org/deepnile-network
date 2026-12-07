@echo off
rem DeepNile's key ceremony (docs\update-trust-spec.md 3c2). Double click it on the offline computer, from the kit stick.
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0ceremony.ps1"
