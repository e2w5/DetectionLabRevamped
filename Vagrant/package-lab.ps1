# Purpose: For instructors. Packs the four finished VMs into Boxes\prebuilt, so students can start the lab without building it.
# Run build-lab.ps1 -FullBuild first and check that the lab works. The VMs are shut down while they are packed.
#
# Keep the packed boxes on an internal server:
#  - logger.box contains the Splunk license if you supplied one.
#  - The Windows evaluation periods keep running. win11 lasts 90 days from the build, dc and wef 180 days.
#    Build and pack the lab again before then.
param([string]$OutputDir = (Join-Path $PSScriptRoot '..\Boxes\prebuilt'))

Set-Location $PSScriptRoot
$env:Path = [Environment]::GetEnvironmentVariable('Path', 'Machine') + ';' + [Environment]::GetEnvironmentVariable('Path', 'User') + ';C:\Program Files\Oracle\VirtualBox'
$env:DETECTIONLAB_FULL_BUILD = '1'
$names = 'win11', 'wef', 'dc', 'logger' # Domain members shut down before the domain controller

$existing = @($names | Where-Object { Test-Path (Join-Path $OutputDir "$_.box") })
if ($existing) {
  Write-Host "$OutputDir already contains: $($existing -join ', '). Move or delete these boxes first." -ForegroundColor Red
  exit 1
}
New-Item -ItemType Directory -Force $OutputDir | Out-Null
$OutputDir = (Resolve-Path $OutputDir).Path

foreach ($name in $names) {
  Write-Host "$('[{0:HH:mm}]' -f (Get-Date)) Shutting down $name"
  & vagrant halt $name
  if (-not ((& vagrant status $name --machine-readable) -match ',state,poweroff')) {
    Write-Host "$name did not shut down, or it was never built. Nothing was packed." -ForegroundColor Red
    exit 1
  }
}

$failed = $false
foreach ($name in $names) {
  $box = Join-Path $OutputDir "$name.box"
  $started = Get-Date
  Write-Host "$('[{0:HH:mm}]' -f (Get-Date)) Packing $name"
  & vagrant package $name --output $box
  if ($LASTEXITCODE -ne 0 -or -not (Test-Path $box)) {
    Write-Host "Packing $name failed" -ForegroundColor Red
    Remove-Item $box -ErrorAction SilentlyContinue # A partial box must never be used
    $failed = $true
    continue
  }
  Write-Host ("{0:HH:mm} {1}: {2:N1} GB in {3:N0} minutes" -f (Get-Date), $name, ((Get-Item $box).Length / 1GB), ((Get-Date) - $started).TotalMinutes)
}
if ($failed) { exit 1 }
Write-Host "Done. Copy $OutputDir to the internal mirror." -ForegroundColor Green
