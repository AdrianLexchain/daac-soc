# Download Docker images on Windows (internet) for offline Ubuntu server.
# Usage: powershell -ExecutionPolicy Bypass -File deploy_tool\prepare_offline_bundle.ps1

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$BundleDir = Join-Path $Root "offline-bundle"
$ImagesDir = Join-Path $BundleDir "images"
$ToolsDir = Join-Path $BundleDir "tools"
$Crane = Join-Path $ToolsDir "crane.exe"

New-Item -ItemType Directory -Force -Path $ImagesDir, $ToolsDir | Out-Null

# --- Download crane if missing ---
if (-not (Test-Path $Crane)) {
  Write-Host "=== Downloading crane ==="
  $ver = "v0.21.7"
  $url = "https://github.com/google/go-containerregistry/releases/download/$ver/go-containerregistry_Windows_x86_64.tar.gz"
  $tgz = Join-Path $env:TEMP "go-containerregistry.tar.gz"
  Invoke-WebRequest -Uri $url -OutFile $tgz -UseBasicParsing
  tar -xzf $tgz -C $ToolsDir crane.exe
  Remove-Item $tgz -Force
}

$env:PATH = "$ToolsDir;$env:PATH"

# --- Pull Linux amd64 images (Ubuntu server arch) ---
$images = @(
  @{ Name = "node:20-alpine"; File = "node-20-alpine.tar" },
  @{ Name = "debian:bookworm-slim"; File = "debian-bookworm-slim.tar" }
)

Write-Host "=== Pulling Docker images (linux/amd64) ==="
foreach ($img in $images) {
  $out = Join-Path $ImagesDir $img.File
  if (Test-Path $out) {
    Write-Host "  skip (exists): $($img.Name)"
    continue
  }
  Write-Host "  pulling: $($img.Name) ..."
  & $Crane pull --platform linux/amd64 $img.Name $out
  if ($LASTEXITCODE -ne 0) { throw "crane pull failed: $($img.Name)" }
}

# --- Package pro-engine source (binaries + configs + alarm-shipper) ---
Write-Host "=== Packaging pro-engine source ==="
$ProTar = Join-Path $BundleDir "pro-engine-deploy.tar.gz"
Push-Location (Join-Path $Root "pro-engine")
tar -czf $ProTar Dockerfile Dockerfile.dsiem pro-engine-linux dsiem configs directives scripts web alarm-shipper
Pop-Location

# --- Package dashboard dist ---
Write-Host "=== Packaging dashboard ==="
$UiTar = Join-Path $BundleDir "daac-soc-ui-deploy.tar.gz"
Push-Location (Join-Path $Root "soc_app\daac-soc-ui")
tar -czf $UiTar dist server-pure.js Dockerfile package.json
Pop-Location

# --- Copy deploy scripts ---
Copy-Item (Join-Path $Root "deploy_tool\add_pro_engine.py") (Join-Path $BundleDir "add_pro_engine.py") -Force
Copy-Item (Join-Path $Root "deploy_tool\deploy_remote.sh") (Join-Path $BundleDir "deploy_remote.sh") -Force
Copy-Item (Join-Path $Root "deploy_tool\deploy_offline_remote.sh") (Join-Path $BundleDir "deploy_offline_remote.sh") -Force

# --- Manifest ---
$manifest = @{
  created = (Get-Date -Format "yyyy-MM-dd HH:mm:ss")
  images = $images | ForEach-Object { $_.File }
  bundles = @("pro-engine-deploy.tar.gz", "daac-soc-ui-deploy.tar.gz")
  note = "Load images with: docker load -i <file.tar> on Ubuntu server"
}
$manifest | ConvertTo-Json | Set-Content (Join-Path $BundleDir "manifest.json")

Write-Host ""
Write-Host "=== Offline bundle ready: $BundleDir ==="
Get-ChildItem $BundleDir -Recurse -File | Select-Object FullName, @{N='MB';E={[math]::Round($_.Length/1MB,1)}}
