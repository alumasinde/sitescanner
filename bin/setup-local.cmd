@echo off
REM Double-click to set up https://scan.albatechsolutions.co.ke locally (asks for Administrator).
REM Pass -Remove to undo the hosts entry:  setup-local.cmd -Remove
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0setup-local.ps1" %*
