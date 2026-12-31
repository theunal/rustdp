# Installs and starts a pinned Redis server for the Windows test job.
param(
    [int]$Port = 6379
)

$ErrorActionPreference = 'Stop'

$version = '8.12.2'
$asset = "Redis-$version-Windows-x64-msys2.zip"
$sha256 = '885BBE7C561448D65B7330A74B173A215A9003EF6299EAF765D6E0F9F775C16A'
$url = "https://github.com/redis-windows/redis-windows/releases/download/$version/$asset"

$root = Join-Path $env:RUNNER_TEMP 'redis-windows'
$zip = Join-Path $root $asset
if (Test-Path $root) {
    Remove-Item -Recurse -Force $root
}
New-Item -ItemType Directory -Path $root | Out-Null

Write-Host "Downloading $url"
Invoke-WebRequest -Uri $url -OutFile $zip
$actual = (Get-FileHash -Path $zip -Algorithm SHA256).Hash
if ($actual -ne $sha256) {
    throw "Redis archive SHA256 mismatch: expected $sha256, got $actual"
}

Expand-Archive -Path $zip -DestinationPath $root
$server = Get-ChildItem -Path $root -Recurse -Filter 'redis-server.exe' | Select-Object -First 1
if (-not $server) {
    throw 'redis-server.exe was not found in the Redis archive'
}
$cli = Join-Path $server.DirectoryName 'redis-cli.exe'
$out = Join-Path $root 'redis.out.log'
$err = Join-Path $root 'redis.err.log'

# Run from the extracted directory so this MSYS2 build does not need Cygwin path conversion.
$process = Start-Process -FilePath $server.FullName `
    -WorkingDirectory $server.DirectoryName `
    -ArgumentList @('--port', "$Port", '--bind', '127.0.0.1', '--dir', '.') `
    -WindowStyle Hidden -PassThru `
    -RedirectStandardOutput $out -RedirectStandardError $err

for ($i = 0; $i -lt 30; $i++) {
    $reply = & $cli -h 127.0.0.1 -p $Port ping 2>$null
    if ($LASTEXITCODE -eq 0 -and ($reply -join '').Trim() -eq 'PONG') {
        Write-Host "Redis is ready on 127.0.0.1:$Port (pid $($process.Id))"
        exit 0
    }
    if ($process.HasExited) {
        break
    }
    Start-Sleep -Seconds 1
}

if (Test-Path $err) {
    Get-Content $err
}
if (Test-Path $out) {
    Get-Content $out
}
throw "Redis did not become ready on 127.0.0.1:$Port"
