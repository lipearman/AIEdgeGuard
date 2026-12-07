@echo off
rem EdgeGuard host isolation: Wazuh active response wrapper for Windows agents.
rem Wazuh writes one JSON line to stdin; the PowerShell script reads it.
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%~dp0edgeguard-isolate.ps1" %*
exit /b %ERRORLEVEL%
