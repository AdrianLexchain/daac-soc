# Upload offline bundle and deploy to air-gapped Ubuntu server.
# Run prepare_offline_bundle.ps1 first.

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$BundleDir = Join-Path $Root "offline-bundle"
$Plink = "$env:TEMP\wazuh_audit\plink.exe"
$Pscp  = "$env:TEMP\wazuh_audit\pscp.exe"
$HostKey = "SHA256:gsl0Bk3nEt9wmy3bNiPl7aumuf5O5+6/fNfFoGFERn0"
$Remote = "wazuhadmin@10.200.131.63"
$Pw = "fWGGuwQSf0mFaTQmfglF"

function Invoke-Remote([string]$Cmd) {
  & $Plink -batch -ssh -hostkey $HostKey -pw $Pw $Remote $Cmd
  if ($LASTEXITCODE -ne 0) { throw "Remote command failed: $Cmd" }
}

function Send-File([string]$Local, [string]$RemotePath) {
  & $Pscp -batch -hostkey $HostKey -pw $Pw $Local "${Remote}:${RemotePath}"
  if ($LASTEXITCODE -ne 0) { throw "Upload failed: $Local" }
}

if (-not (Test-Path $BundleDir)) {
  throw "Run prepare_offline_bundle.ps1 first"
}

Write-Host "=== Uploading offline bundle ==="
Invoke-Remote "mkdir -p /home/wazuhadmin/offline-bundle/images /home/wazuhadmin/deploy /home/wazuhadmin/pro-engine /home/wazuhadmin/daac-soc-ui"

foreach ($tar in @("node-20-alpine.tar", "debian-bookworm-slim.tar")) {
  $local = Join-Path $BundleDir "images\$tar"
  if (Test-Path $local) {
    Write-Host "  uploading $tar ..."
    Send-File $local "/home/wazuhadmin/offline-bundle/images/"
  }
}

Send-File (Join-Path $BundleDir "pro-engine-deploy.tar.gz") "/home/wazuhadmin/offline-bundle/"
Send-File (Join-Path $BundleDir "daac-soc-ui-deploy.tar.gz") "/home/wazuhadmin/offline-bundle/"
Send-File (Join-Path $BundleDir "add_pro_engine.py") "/home/wazuhadmin/deploy/"
Send-File (Join-Path $BundleDir "deploy_remote.sh") "/home/wazuhadmin/deploy/"
Send-File (Join-Path $Root "deploy_tool\deploy_offline_remote.sh") "/home/wazuhadmin/deploy/"

Write-Host "=== Running offline deploy on server ==="
Invoke-Remote "sed -i 's/\r$//' /home/wazuhadmin/deploy/deploy_offline_remote.sh && bash /home/wazuhadmin/deploy/deploy_offline_remote.sh"

Write-Host "=== Deploy finished ==="
