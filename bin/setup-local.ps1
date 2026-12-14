<#
  Local setup for SiteScanner on Windows + XAMPP.
  Runs the site at https://scan.albatechsolutions.co.ke (and http://, which redirects to https).

  Usage (from an Administrator PowerShell):
    powershell -ExecutionPolicy Bypass -File C:\projects\sitescanner\bin\setup-local.ps1
    powershell -ExecutionPolicy Bypass -File C:\projects\sitescanner\bin\setup-local.ps1 -Remove

  -Remove takes the hosts entry out again, so this PC reaches the REAL live site.

  What it does (each step is safe to re-run):
    1. hosts file: 127.0.0.1 scan.albatechsolutions.co.ke
    2. trusts the local dev CA (C:\xampp\apache\conf\ssl.local\albatech-local-ca.crt) for Chrome/Edge
    3. checks the Apache config, then restarts Apache
    4. runs database migrations (php bin\migrate.php)
    5. requests the site to confirm it works
#>
param(
    [switch]$Remove,
    [string]$Domain = 'scan.albatechsolutions.co.ke',
    [string]$Xampp = 'C:\xampp'
)

$ErrorActionPreference = 'Stop'
$Project = Split-Path -Parent $PSScriptRoot
$HostsFile = "$env:SystemRoot\System32\drivers\etc\hosts"
$CaFile = Join-Path $Xampp 'apache\conf\ssl.local\albatech-local-ca.crt'

function Step($msg) { Write-Host "`n==> $msg" -ForegroundColor Cyan }
function Ok($msg) { Write-Host "    OK  $msg" -ForegroundColor Green }
function Warn($msg) { Write-Host "    !!  $msg" -ForegroundColor Yellow }

# Self-elevate: the hosts file and machine certificate store need Administrator.
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    $argList = @('-NoExit', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`"")
    if ($Remove) { $argList += '-Remove' }
    Start-Process powershell -Verb RunAs -ArgumentList $argList
    exit
}

$entry = "127.0.0.1`t$Domain`t# sitescanner-local"
$lines = Get-Content $HostsFile -ErrorAction SilentlyContinue
$clean = $lines | Where-Object { $_ -notmatch "\s$([regex]::Escape($Domain))(\s|$)" }

if ($Remove) {
    Step "Removing $Domain from the hosts file"
    Set-Content -Path $HostsFile -Value $clean -Encoding ASCII
    ipconfig /flushdns | Out-Null
    Ok "Removed. This PC now reaches the live $Domain again."
    exit
}

Step "hosts file"
Set-Content -Path $HostsFile -Value (@($clean) + $entry) -Encoding ASCII
ipconfig /flushdns | Out-Null
Ok "$Domain -> 127.0.0.1"

Step "Trusting the local dev certificate authority"
if (Test-Path $CaFile) {
    $ca = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 $CaFile
    $existing = Get-ChildItem Cert:\LocalMachine\Root | Where-Object { $_.Thumbprint -eq $ca.Thumbprint }
    if ($existing) { Ok 'Already trusted' }
    else { Import-Certificate -FilePath $CaFile -CertStoreLocation Cert:\LocalMachine\Root | Out-Null; Ok 'Trusted (restart Chrome/Edge if it was open)' }
    Warn 'Firefox keeps its own list: Settings > Privacy & Security > Certificates > View Certificates > Authorities > Import that file, if you use Firefox.'
} else {
    Warn "CA file not found at $CaFile (https will show a warning)"
}

Step 'Apache'
$httpd = Join-Path $Xampp 'apache\bin\httpd.exe'
& $httpd -t 2>&1 | ForEach-Object { Write-Host "    $_" }
if ($LASTEXITCODE -ne 0) { throw 'Apache config test failed. Nothing was restarted.' }
$svc = Get-Service -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^Apache' }
if ($svc) {
    Restart-Service $svc.Name -Force
    Ok "Restarted service $($svc.Name)"
} else {
    Get-Process httpd -ErrorAction SilentlyContinue | Stop-Process -Force
    Start-Sleep -Seconds 1
    Start-Process -FilePath $httpd -WorkingDirectory (Join-Path $Xampp 'apache') -WindowStyle Hidden
    Start-Sleep -Seconds 2
    if (Get-Process httpd -ErrorAction SilentlyContinue) { Ok 'Apache restarted (XAMPP Control Panel will show it as running)' }
    else { throw 'Apache did not start. Check C:\xampp\apache\logs\error.log' }
}

Step 'Database migrations'
$php = (Get-Command php -ErrorAction SilentlyContinue).Source
if (-not $php) { $php = Join-Path $Xampp 'php\php.exe' }
$ver = & $php -r 'echo PHP_VERSION;'
Write-Host "    PHP $ver ($php)"
if ([version]($ver -replace '[^\d.].*$', '') -lt [version]'8.1') { throw "SiteScanner needs PHP 8.1+, found $ver" }
if (-not (Test-NetConnection -ComputerName 127.0.0.1 -Port 3306 -InformationLevel Quiet -WarningAction SilentlyContinue)) {
    Warn 'MySQL is not listening on port 3306. Start MySQL in the XAMPP Control Panel, then run: php bin\migrate.php'
} else {
    Push-Location $Project
    try { & $php bin\migrate.php; & $php bin\migrate.php status } finally { Pop-Location }
}

Step 'Checking the site'
foreach ($url in @("http://$Domain/", "https://$Domain/")) {
    try {
        $r = Invoke-WebRequest -Uri $url -UseBasicParsing -MaximumRedirection 0 -TimeoutSec 15 -ErrorAction Stop
        Ok "$url -> $($r.StatusCode)"
    } catch {
        $code = $_.Exception.Response.StatusCode.value__
        if ($code -ge 300 -and $code -lt 400) { Ok "$url -> $code redirect to $($_.Exception.Response.Headers.Location)" }
        else { Warn "$url -> $($_.Exception.Message)" }
    }
}
Write-Host "`nDone. Open https://$Domain/" -ForegroundColor Green
Write-Host "To reach the real live site from this PC again: setup-local.ps1 -Remove`n"
