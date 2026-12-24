# DetectionLabRevamped Orientation Lab

_Last update: 24/12/2026. This lab replaces 5-2-1 (lab guide) and 5-2-2 (orientation lab)._

DetectionLabRevamped is a blue team test environment with a SIEM and an Active Directory domain that represents a realistic enterprise. It is a fork of Chris Long's DetectionLab for VirtualBox, with an Ubuntu 24.04 logger, Windows Server 2022 servers and a Windows 11 workstation. It keeps the original blue team and red team tools, such as Splunk, Fleet/osquery, Sysmon, Zeek, Suricata, PurpleSharp and Atomic Red Team.

In this guided lab you start the environment, connect to each host, and check that its security data reaches Splunk and Fleet.

**Contents**
- Exercise 1 - Baseline Connectivity & Access
- Exercise 2 - Splunk Telemetry Validation
- Exercise 3 - Fleet and Event Collection
- Knowledge Check and Post-Lab Restoration
- Appendix A - Building the Lab From Scratch
- Appendix B - Using Your Own Computer
- Appendix C - Troubleshooting and Maintenance
- Appendix D - For Instructors
- Answer Key

## Learning Objectives
- Review the lab topology, credentials, and network layout.
- Validate host connectivity and remote access workflows.
- Confirm blue-team telemetry (Splunk, Fleet/osquery, Sysmon) is operational.
- Execute a safe Atomic Red Team test and observe resulting artifacts.
- Answer scenario-driven questions to reinforce familiarity with the environment.

## Prerequisites
These apply to the lab PCs. For your own computer, see Appendix B.
- About 12 GB of free RAM for the four VMs.
- About 140 GB of free space on C: and 45 GB on D:. The mirror folder on D: needs another 45 GB if the VM files are not there yet.
- An internet connection.

## Time Plan
| Stage | Time measured on a lab PC (32 GB RAM, SSD) | Needs you? |
| --- | --- | --- |
| Install the tools | about 3 minutes | Approve one UAC prompt |
| Copy the ready-made VMs from the mirror folder and start them | about 12 minutes | No |
| Or build the lab from scratch | about 45 minutes | No |

If your lecturer has not supplied ready-made VMs, the lab is built from scratch (Appendix A). Start the build as early as you can and read the rest of this guide while it runs.

## Lab Reference

### Topology
All hosts are on the host-only network `192.168.57.0/24`. The Windows hosts are in the domain `windomain.local`.

| Host | IP Address | Role / Key Services |
| --- | --- | --- |
| logger (Ubuntu 24.04) | 192.168.57.105 | Splunk Enterprise, Fleet, Zeek, Suricata, Guacamole, Velociraptor server |
| dc (Windows Server 2022) | 192.168.57.102 | Domain controller, DNS, Group Policy (auditing, PowerShell logging, event forwarding), Sysmon, osquery, Splunk forwarder, Velociraptor client |
| wef (Windows Server 2022) | 192.168.57.103 | Windows Event Collector (collects events from the other hosts), PowerShell transcript share `\\wef\pslogs`, osquery, Splunk forwarder |
| win11 (Windows 11) | 192.168.57.104 | Employee workstation, Sysmon, osquery, Splunk forwarder, Velociraptor client |

The Windows hosts also contain red team tools: Mimikatz, PowerSploit, BadBlood, PurpleSharp and Atomic Red Team.

### Credentials and URLs
| Service | Address | Username | Password |
| --- | --- | --- | --- |
| Windows hosts and domain | RDP or VirtualBox console | `vagrant` | `vagrant` |
| Splunk | <https://192.168.57.105:8000> | `admin` | `changeme` |
| Fleet | <https://192.168.57.105:8412> | `admin@detectionlab.network` | `Fl33tpassword!` |
| Velociraptor | <https://192.168.57.105:9999> | `admin` | `changeme` |
| Guacamole (remote desktop in the browser) | <http://192.168.57.105:8080/guacamole> | `vagrant` | `vagrant` |

Splunk, Fleet and Velociraptor use self-signed certificates, so your browser shows a warning. Choose **Advanced -> Proceed**. The exercises do not use Velociraptor, but you can open it to look at `dc` and `win11`.

## Exercise 1 - Baseline Connectivity & Access
1. Check that the VM files are on your D: drive. The folder `D:\Mirror\VM\Intrusion Response\prebuilt` should contain `logger.box`, `dc.box`, `wef.box` and `win11.box`. If they are missing, run the CleanSync script on the D: drive to copy them from the lab server.

2. Check whether Hyper-V is active. In PowerShell, run:

   ```powershell
   (Get-CimInstance Win32_ComputerSystem).HypervisorPresent
   ```

   - `False`: Hyper-V and Memory Integrity are not running. **Skip steps 3 and 4**, which saves a restart.
   - `True`: complete steps 3 and 4.

3. Only if step 2 returned `True`: run `Vagrant\Disable-HyperV.bat` from the cloned repository as Administrator (complete steps 5 and 6 first to get it), then restart.
4. Only if step 2 still returns `True` after the restart: disable Memory Integrity (Windows Security -> Device Security -> Core isolation details -> set **Memory integrity** to Off) and restart.

5. Install the tools and disable the VMware adapters. Open PowerShell **as Administrator** and run:

   ```powershell
   Get-NetAdapter -Name 'VMware Network Adapter VMnet*' -ErrorAction SilentlyContinue | Disable-NetAdapter -Confirm:$false
   winget install --id Git.Git --exact --source winget --silent
   winget install --id Oracle.VirtualBox --exact --source winget --silent
   winget install --id Hashicorp.Vagrant --exact --source winget --silent
   winget install --id Microsoft.WindowsTerminal --exact --source winget --silent
   ```

   Skip any tool that is already installed. VirtualBox 7.2 needs Vagrant 2.4.9 or later. You can also disable the adapters by hand (Control Panel -> Network Connections -> right-click each "VMware Network Adapter VMnet*" -> **Disable**).

6. **Close PowerShell and open a new, normal window** so that `git` and `vagrant` are found. Then get the lab files:

   ```powershell
   mkdir D:\Users\cueh -Force
   cd D:\Users\cueh
   git clone https://github.com/e2w5/DetectionLabRevamped.git
   robocopy "D:\Mirror\VM\Intrusion Response\prebuilt" "D:\Users\cueh\DetectionLabRevamped\Boxes\prebuilt" /E /COPY:DAT /R:3 /W:5
   ```

   If `DetectionLabRevamped` already exists, do not clone it again. Run `git pull` inside it to get the latest fixes.

7. Start the lab:

   ```powershell
   cd D:\Users\cueh\DetectionLabRevamped\Vagrant
   powershell -ExecutionPolicy Bypass -File .\build-lab.ps1
   ```

   The script starts `logger`, then `dc`, then `wef` and `win11` together, and tells you when each one is ready. VirtualBox windows open while it runs. Leave them open.

8. Run `vagrant status` to confirm all VMs report `running`.
9. Use `vagrant winrm dc -c "hostname"` and repeat for `wef` and `win11` to verify WinRM reachability.
10. SSH to the logger machine by running `vagrant ssh logger`. Type `exit` to leave.
11. Launch an RDP connection or use the VirtualBox console to access `win11` and confirm you can log on with username `vagrant` and password `vagrant`.
12. On `win11`, open PowerShell and check that it can reach Splunk on `logger`. `TcpTestSucceeded` should be `True`:

   ```powershell
   Test-NetConnection 192.168.57.105 -Port 8000
   ```

## Exercise 2 - Splunk Telemetry Validation
1. Log into Splunk at <https://192.168.57.105:8000> (`admin:changeme`).
2. Confirm the indexes `wineventlog`, `sysmon`, and `osquery` exist via **Settings -> Indexes**. The list has several pages.
3. Run the search `index=* | stats count by host` with the time range **Last 24 hours**.

   Host names are case-sensitive in the results, so the same machine can appear twice: `DC`, `WEF` and `WIN11` are osquery data, while `dc` and `win11` are Sysmon data.

4. Export the search results (CSV) to confirm hosts `dc`, `wef`, and `win11` are reporting. The **Export** button is the download arrow above the results.
5. Confirm that Windows event logs are arriving from all three Windows hosts. Set the time range to **Last 15 minutes** and run:

   ```text
   index=wineventlog | stats count by ComputerName
   ```

   If there are no results, see **Windows event logs are missing** in Appendix C.

6. Create a dashboard panel that tracks events per host over the last 60 minutes:
   - In Splunk, stay in Search & Reporting and run `index=sysmon earliest=-60m latest=now | stats count by host`.
   - Open the **Visualization** tab and choose **Column Chart** (or your preferred type). Make sure the time range is **Last 60 minutes**.
   - Select **Save As -> New Dashboard** (or **Existing Dashboard**). Enter the dashboard title "Orientation Overview", choose **Classic Dashboards**, enter the panel title "Events per Host (Last 60m)", then select **Save to Dashboard**.
   - The chart shows `dc` and `win11` only. The knowledge check asks about this.

## Exercise 3 - Fleet and Event Collection
1. Log into Fleet at <https://192.168.57.105:8412> and open **Hosts**. Confirm that `dc`, `wef` and `win11` are **Online**. `logger` runs Fleet itself and is not in the list.

2. Log on to `wef` (VirtualBox console, RDP or Guacamole), open PowerShell **as Administrator**, and list the event channels that receive events from the other hosts:

   ```powershell
   Get-WinEvent -ListLog WEC* | Where-Object RecordCount | Sort-Object RecordCount -Descending | Select-Object LogName, RecordCount
   ```

3. In the same window, list the newest PowerShell transcripts from the domain:

   ```powershell
   Get-ChildItem \\wef\pslogs -Recurse -File | Sort-Object LastWriteTime -Descending | Select-Object -First 5 FullName, LastWriteTime
   ```

## Knowledge Check
1. Which host runs Splunk Enterprise, and what is its IP address?
2. Where can you find PowerShell transcript logs generated across the domain?
3. Name two Windows hosts that forward Sysmon data and explain how to confirm the forwarder service is healthy.

Please attempt the questions before reviewing the answers below.

## Post-Lab Restoration
- Shut down the VMs with `vagrant halt` from the `Vagrant` directory. This also stops the `logger` disk from filling up. Use `vagrant up` to start them again; the build does not repeat.
- Re-enable VMware network adapters (Control Panel -> Network Connections -> right-click each "VMware Network Adapter VMnet*" and choose **Enable**).
- Only if you disabled Hyper-V in Exercise 1, step 3: run `Vagrant\Enable-HyperV.bat` as Administrator to restore it.
- Only if you turned off Memory Integrity in Exercise 1, step 4: turn it back on and restart.

## Appendix A - Building the Lab From Scratch
Use this only if there is no `prebuilt` folder on the lab server.

1. In Exercise 1, step 6, copy the base boxes instead. You need `logger.box`, `dc.box` and `win11.box`. If `wef.box` is missing, Vagrant downloads it (4.7 GB).

   ```powershell
   robocopy "D:\Mirror\VM\Intrusion Response" "D:\Users\cueh\DetectionLabRevamped\Boxes" /E /COPY:DAT /R:3 /W:5
   ```

2. Copy the `Splunk.License` file from your lecturer into `D:\Users\cueh\DetectionLabRevamped\Boxes`. The trial license inside `logger.box` has expired, and Splunk will not run searches without a valid one.
3. Continue with Exercise 1, step 7. The same command builds the lab, which takes about 45 minutes. You can ignore failed installs of Process Hacker (`wef`), and of 7zip and NirLauncher (`win11`): this lab does not use them.

## Appendix B - Using Your Own Computer
You need:
- 16 GB of RAM or more, and about 140 GB of free disk space.
- Virtualization enabled in the BIOS/UEFI, and Hyper-V turned off (Exercise 1, steps 2 to 4).
- Git, VirtualBox and Vagrant (Exercise 1, step 5). VirtualBox 7.2 needs Vagrant 2.4.9 or later. Keep VirtualBox and its Extension Pack on the same version.

The lab server is not available at home, so Vagrant downloads the base boxes and builds the lab from scratch. This takes longer than on the lab PCs. You do not need a Splunk license file: a new Splunk installation includes its own trial license, which lasts 60 days.

```powershell
git clone https://github.com/e2w5/DetectionLabRevamped.git
cd DetectionLabRevamped\Vagrant
powershell -ExecutionPolicy Bypass -File .\build-lab.ps1
```

## Appendix C - Troubleshooting and Maintenance

### `VBoxManage.exe` is not in PATH
If Vagrant cannot find `VBoxManage.exe`, VirtualBox is installed but its install directory is not available in the terminal PATH.

Fix it in PowerShell:

```powershell
$env:Path += ";C:\Program Files\Oracle\VirtualBox"
VBoxManage --version
```

If that works, add it to the user PATH permanently and open a new terminal:

```powershell
[Environment]::SetEnvironmentVariable(
  "Path",
  [Environment]::GetEnvironmentVariable("Path", "User") + ";C:\Program Files\Oracle\VirtualBox",
  "User"
)
```

Then retry from the Vagrant directory:

```powershell
cd D:\Users\cueh\DetectionLabRevamped\Vagrant
vagrant up logger
```

### Git reports "detected dubious ownership"
The repository folder was created by a different Windows account. Tell Git that you trust it, then retry:

```powershell
git config --global --add safe.directory D:/Users/cueh/DetectionLabRevamped
```

### `bento/ubuntu-24.04` box provider error
If `vagrant up logger` fails because `bento/ubuntu-24.04` is being requested with provider `virtualbox`, register the local logger box manually.

From the Vagrant directory, run:

```powershell
cd D:\Users\cueh\DetectionLabRevamped\Vagrant
vagrant box add bento/ubuntu-24.04 ..\Boxes\logger.box --provider virtualbox --force
vagrant up logger
```

If `..\Boxes\logger.box` does not exist, copy the VM box files from the lab mirror again:

```powershell
robocopy "D:\Mirror\VM\Intrusion Response" "D:\Users\cueh\DetectionLabRevamped\Boxes" /E /COPY:DAT /R:3 /W:5
```

### VirtualBox host-only adapter error
If `vagrant up`, `vagrant up logger`, or `vagrant up dc` fails with the error below, VirtualBox is installed but its host-only networking driver is missing or only partially registered:

```text
VBoxManage.exe: error: Failed to create the host-only adapter
VBoxManage.exe: error: Could not find Host Interface Networking driver! Please reinstall
VBoxManage.exe: error: Details: code E_FAIL (0x80004005)
```

Fix it from an Administrator PowerShell prompt:

- Install the VirtualBox network drivers:

   ```powershell
   & "C:\Program Files\Oracle\VirtualBox\VBoxDrvInst.exe" install --inf-file "C:\Program Files\Oracle\VirtualBox\drivers\network\netlwf\VBoxNetLwf.inf"
   & "C:\Program Files\Oracle\VirtualBox\VBoxDrvInst.exe" install --inf-file "C:\Program Files\Oracle\VirtualBox\drivers\network\netadp6\VBoxNetAdp6.inf"
   ```

   If the command returns `VERR_ACCESS_DENIED`, close the terminal, reopen PowerShell with **Run as Administrator**, and run the commands again. Approve the Windows UAC prompt if one appears.

- Verify the drivers and host-only adapter:

   ```powershell
   pnputil /enum-drivers | Select-String -Pattern "vboxnetlwf|vboxnetadp6" -Context 2
   sc.exe query VBoxNetLwf
   VBoxManage list hostonlyifs
   ```

- If no adapter has the IP address `192.168.57.1`, create one and set its address. Use the adapter name that the first command prints:

   ```powershell
   VBoxManage hostonlyif create
   VBoxManage hostonlyif ipconfig "VirtualBox Host-Only Ethernet Adapter #2" --ip 192.168.57.1 --netmask 255.255.255.0
   ```

- Retry the lab build:

   ```powershell
   cd D:\Users\cueh\DetectionLabRevamped\Vagrant
   vagrant up logger
   ```

The expected DetectionLab host-only network is `192.168.57.0/24`; after the fix, VirtualBox should show an adapter such as `VirtualBox Host-Only Ethernet Adapter #2` with IP `192.168.57.1`.

### `build-lab.ps1` stops because a VM failed
The script shows the last lines of the log. The full log is `vagrant-up-<vm>.log` in the `Vagrant` directory. Fix the cause, delete only the VM that failed, and run the script again. For example, for `wef`:

```powershell
vagrant destroy wef -f
powershell -ExecutionPolicy Bypass -File .\build-lab.ps1
```

### The Splunk page does not open
Restart Splunk and check that ports 8000, 8089 and 9997 are listed:

```powershell
vagrant ssh logger -c "sudo systemctl restart splunk; sudo ss -ltn | grep -E ':(8000|8089|9997) '"
```

### Splunk reports an expired license
Install the current `Splunk.License` file from your lecturer (change the first path to where you saved it):

```powershell
vagrant upload "$env:USERPROFILE\Downloads\Splunk.License" /tmp/splunk.license logger
vagrant ssh logger -c "sudo install -D -o splunk -g splunk -m 600 /tmp/splunk.license /opt/splunk/etc/licenses/enterprise/splunk.license; rm /tmp/splunk.license; sudo systemctl restart splunk"
```

### Windows event logs are missing
If `index=wineventlog` shows no new events, restart the forwarder on `wef` and wait one minute:

```powershell
vagrant winrm wef -e -c "Restart-Service SplunkForwarder -Force; Get-Service SplunkForwarder"
```

`wef` sends only events that arrive while the forwarder is running, so older events do not appear in Splunk. They are still in Event Viewer on `wef`.

### Hosts stop reporting to Splunk
Check the free disk space on `logger`:

```powershell
vagrant ssh logger -c "df -h /; sudo ss -ltn | grep 9997"
```

If less than 5 GB is free, Splunk stops receiving data and closes port 9997. Shut the lab down with `vagrant halt` when you are not using it, and ask your lecturer for help.

### A Windows VM shuts down every hour
The Windows evaluation period has ended. Ask your lecturer for newer VM files, then delete the VMs and the old copies, copy the new files as in Exercise 1, step 6, and start the lab again:

```powershell
vagrant destroy -f
vagrant box list
vagrant box remove detectionlab/logger-prebuilt --force
vagrant box remove detectionlab/dc-prebuilt --force
vagrant box remove detectionlab/wef-prebuilt --force
vagrant box remove detectionlab/win11-prebuilt --force
```

### Repairing one VM
Run these commands from the `Vagrant` directory. The examples use `wef`.

- WinRM does not answer, or the VM has the wrong IP address: restart the VM. Vagrant sets the address from the topology table again.

   ```powershell
   vagrant reload wef
   ```

- The VM is damaged: delete it and create it again.

   ```powershell
   vagrant destroy wef -f
   powershell -ExecutionPolicy Bypass -File .\build-lab.ps1
   ```

- Atomic Red Team is missing on `dc` or `wef`: install the red team tools again. On `win11`, Microsoft Defender blocks this script, so delete the VM and create it again instead.

   ```powershell
   vagrant winrm wef -e -c "& 'C:\vagrant\scripts\install-redteam.ps1'"
   ```

### Microsoft Defender blocks scripts on `win11`
Defender does not scan `C:\Tools`, where the red team tools are installed. If it blocks a lab script somewhere else, turn off real-time protection for a short time, inside the `win11` VM only and never on your own computer: open **Windows Security -> Virus & threat protection -> Manage settings** and set **Real-time protection** to Off. Tamper Protection is on in this VM, so PowerShell commands cannot change this setting. Turn it on again when you are done.

## Appendix D - For Instructors

### Preparing the ready-made VMs
1. Put `Splunk.License` in the `Boxes` folder. Git ignores this folder. Never commit the license to the public repository.
2. Build the lab from the base boxes and check that Exercise 2 works:

   ```powershell
   powershell -ExecutionPolicy Bypass -File .\build-lab.ps1 -FullBuild
   ```

3. Pack the VMs. This shuts them down and takes about 40 minutes:

   ```powershell
   powershell -ExecutionPolicy Bypass -File .\package-lab.ps1
   ```

4. Copy `Boxes\prebuilt` (four files, 44 GB) to `VM\Intrusion Response\prebuilt` on the lab server. Keep these files internal: `logger.box` contains your Splunk license.

The Windows evaluation periods start when you build the lab: `win11` lasts 90 days, `dc` and `wef` last 180 days. Repeat these steps before the first one ends.

<br />
<br />
<br />
<br />
<br />
<br />
<br />
<br />
<br />
<br />

## Answer Key
- `logger` at 192.168.57.105 hosts Splunk Enterprise.
- PowerShell transcripts reside on the WEF server share at `\\wef\pslogs`.
- `dc` and `win11` forward Sysmon. `wef` has no Sysmon service of its own. Confirm by running `Get-Service SplunkForwarder, Sysmon64` on each host (or `services.msc`) and verifying recent events in Splunk with `index=sysmon | stats count by host`.
