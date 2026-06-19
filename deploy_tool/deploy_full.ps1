# Full DSIEM + Dashboard Deployment
# Run from PowerShell: .\deploy_tool\deploy_full.ps1

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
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

Write-Host "=== Packaging pro-engine ==="
$TarPath = Join-Path $env:TEMP "pro-engine-deploy.tar.gz"
if (Test-Path $TarPath) { Remove-Item $TarPath -Force }
Push-Location (Join-Path $Root "pro-engine")
tar -czf $TarPath `
  Dockerfile Dockerfile.dsiem pro-engine-linux dsiem `
  configs directives scripts web alarm-shipper
Pop-Location

Write-Host "=== Uploading dashboard files ==="
Invoke-Remote "rm -rf /home/wazuhadmin/daac-soc-ui/dist"
Send-File (Join-Path $Root "soc_app\daac-soc-ui\server-pure.js") "/home/wazuhadmin/daac-soc-ui/"
Send-File (Join-Path $Root "soc_app\daac-soc-ui\Dockerfile") "/home/wazuhadmin/daac-soc-ui/"
Send-File (Join-Path $Root "soc_app\daac-soc-ui\package.json") "/home/wazuhadmin/daac-soc-ui/"
& $Pscp -batch -hostkey $HostKey -pw $Pw -r (Join-Path $Root "soc_app\daac-soc-ui\dist") "${Remote}:/home/wazuhadmin/daac-soc-ui/"

Write-Host "=== Uploading pro-engine bundle ==="
Invoke-Remote "mkdir -p /home/wazuhadmin/pro-engine /home/wazuhadmin/deploy/filebeat /home/wazuhadmin/deploy/logstash/pipeline"
Send-File $TarPath "/home/wazuhadmin/pro-engine/pro-engine-deploy.tar.gz"
Send-File (Join-Path $Root "deploy_tool\add_pro_engine.py") "/home/wazuhadmin/deploy/"
Send-File (Join-Path $Root "deploy_tool\deploy_remote.sh") "/home/wazuhadmin/deploy/"
Send-File (Join-Path $Root "pro-engine\configs\filebeat\filebeat.yml") "/home/wazuhadmin/deploy/filebeat/"
Send-File (Join-Path $Root "pro-engine\configs\logstash\pipeline\80_siem.conf") "/home/wazuhadmin/deploy/logstash/pipeline/"

Write-Host "=== Running remote deploy ==="
Invoke-Remote "sed -i 's/\r$//' /home/wazuhadmin/deploy/deploy_remote.sh /home/wazuhadmin/deploy/add_pro_engine.py 2>/dev/null; cd /home/wazuhadmin/pro-engine && tar -xzf pro-engine-deploy.tar.gz && chmod +x pro-engine-linux dsiem scripts/dsiem-start.sh && sed -i 's/\r$//' scripts/dsiem-start.sh && bash /home/wazuhadmin/deploy/deploy_remote.sh"

Write-Host "=== Done ==="
