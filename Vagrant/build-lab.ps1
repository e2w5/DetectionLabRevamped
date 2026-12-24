# Purpose: Builds or starts the whole lab in the right order.
# logger and dc come first because the other hosts depend on them. wef and win11 are then built at the same time.
# Usage: .\build-lab.ps1             Uses the finished VMs in Boxes\prebuilt when they exist
#        .\build-lab.ps1 -FullBuild  Always builds from the base boxes
param([switch]$FullBuild)

Set-Location $PSScriptRoot
$env:Path = [Environment]::GetEnvironmentVariable('Path', 'Machine') + ';' + [Environment]::GetEnvironmentVariable('Path', 'User') + ';C:\Program Files\Oracle\VirtualBox'
$env:VAGRANT_DEFAULT_PROVIDER = 'virtualbox'
if ($FullBuild) { $env:DETECTIONLAB_FULL_BUILD = '1' }

foreach ($tool in 'vagrant', 'VBoxManage') {
  if (-not (Get-Command $tool -ErrorAction SilentlyContinue)) {
    Write-Host "$tool was not found. Install it, open a new PowerShell window and try again." -ForegroundColor Red
    exit 1
  }
}
if (-not ((& vagrant plugin list) -match 'vagrant-reload')) { & vagrant plugin install vagrant-reload }

$started = Get-Date

function Start-LabVm($Name) {
  $log = Join-Path $PSScriptRoot "vagrant-up-$Name.log"
  # Vagrant treats a VM whose setup failed as finished, so remember which VM failed
  $failed = Join-Path $PSScriptRoot "vagrant-failed-$Name.log"
  $idFile = Join-Path $PSScriptRoot ".vagrant\machines\$Name\virtualbox\id"
  if ((Test-Path $failed) -and (Test-Path $idFile) -and (Get-Content $failed) -eq (Get-Content $idFile)) {
    Write-Host "The last build of $Name failed. Delete it first: vagrant destroy $Name -f" -ForegroundColor Red
    exit 1
  }
  Remove-Item $failed -ErrorAction SilentlyContinue
  Write-Host "$('[{0:HH:mm}]' -f (Get-Date)) Starting $Name (log: $log)"
  $process = Start-Process cmd.exe -ArgumentList "/c vagrant up $Name > `"$log`" 2>&1" -WindowStyle Hidden -PassThru
  $null = $process.Handle # Needed to read ExitCode later
  # Two Vagrant processes that start at the same moment fail while they load plugins, so wait until this one is past that
  $limit = (Get-Date).AddSeconds(90)
  while (-not $process.HasExited -and (Get-Date) -lt $limit -and -not ((Test-Path $log) -and (Select-String -Path $log -Pattern 'Bringing machine' -Quiet))) {
    Start-Sleep -Seconds 2
  }
  [pscustomobject]@{ Name = $Name; Process = $process; Log = $log; Failed = $failed; IdFile = $idFile }
}

function Wait-LabVm($Vms) {
  $ok = $true
  foreach ($vm in $Vms) {
    $vm.Process.WaitForExit()
    if ($vm.Process.ExitCode -eq 0) {
      Write-Host "$('[{0:HH:mm}]' -f (Get-Date)) $($vm.Name) is ready" -ForegroundColor Green
    } else {
      $ok = $false
      Write-Host "$('[{0:HH:mm}]' -f (Get-Date)) $($vm.Name) failed. Last lines of $($vm.Log):" -ForegroundColor Red
      Get-Content $vm.Log -Tail 15 | Out-Host
      if (Test-Path $vm.IdFile) { Copy-Item $vm.IdFile $vm.Failed }
      Write-Host "To build it again: vagrant destroy $($vm.Name) -f; .\build-lab.ps1" -ForegroundColor Yellow
    }
  }
  $ok
}

foreach ($group in @('logger'), @('dc'), @('wef', 'win11')) {
  $vms = @($group | ForEach-Object { Start-LabVm $_ })
  if (-not (Wait-LabVm $vms | Select-Object -Last 1)) {
    Write-Host "The build stopped. VMs that are ready are kept." -ForegroundColor Red
    exit 1
  }
}

Write-Host "All VMs are ready after $([int]((Get-Date) - $started).TotalMinutes) minutes." -ForegroundColor Green
& vagrant status
