import os from "os";

export interface WindowsSupportMatrix {
  hostOs: string;
  localPowerShellCimAvailable: boolean;
  remoteWinRmAvailable: boolean;
  supportedModes: string[];
  notes: string;
}

export function getWinRmSupportMatrix(): WindowsSupportMatrix {
  const isWin = os.platform() === "win32";
  return {
    hostOs: os.platform(),
    localPowerShellCimAvailable: isWin,
    remoteWinRmAvailable: true,
    supportedModes: isWin
      ? [
          "Windows local host -> Windows remote via PowerShell CIM / WinRM (Negotiate/NTLM)",
          "Windows host -> Any target via WinRM HTTP/HTTPS (ports 5985/5986)",
        ]
      : [
          "Linux host -> Windows target via WinRM HTTPS Basic SOAP (port 5986)",
          "Note: HTTP Basic (port 5985) is disabled; Kerberos/NTLM DCOM requires running NetVOLT on Windows",
        ],
    notes: isWin
      ? "Uses powershell.exe -NoProfile -NonInteractive -EncodedCommand with credentials passed via process environment."
      : "Pure-Node WinRM HTTPS WS-Management transport active. Enable WinRM HTTPS on target Windows hosts.",
  };
}

export function encodePowerShellUtf16(script: string): string {
  return Buffer.from(script, "utf16le").toString("base64");
}

export function buildWindowsInventoryScript(targetIp: string): string {
  if (!/^[a-zA-Z0-9.:-]+$/.test(targetIp)) {
    throw new Error("Invalid Windows target host/IP");
  }
  const isLocal =
    targetIp === "127.0.0.1" || targetIp.toLowerCase() === os.hostname().toLowerCase();

  const inventoryBody = `
$ErrorActionPreference = 'SilentlyContinue'
$cs = Get-CimInstance Win32_ComputerSystem | Select-Object -First 1
$os = Get-CimInstance Win32_OperatingSystem | Select-Object -First 1
$bios = Get-CimInstance Win32_BIOS | Select-Object -First 1
$bb = Get-CimInstance Win32_BaseBoard | Select-Object -First 1
$cpus = @(Get-CimInstance Win32_Processor | ForEach-Object { @{ name=$_.Name; cores=$_.NumberOfCores; clockMhz=$_.MaxClockSpeed } })
$disks = @(Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3" | ForEach-Object { @{ name=$_.DeviceID; sizeBytes=[int64]$_.Size; freeBytes=[int64]$_.FreeSpace; model=$_.VolumeName } })
$netStats = @{}; Get-NetAdapterStatistics | ForEach-Object { $netStats[$_.ifIndex] = $_ }
$netIps = @{}; Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -ne '127.0.0.1' } | ForEach-Object { if (-not $netIps.ContainsKey($_.InterfaceIndex)) { $netIps[$_.InterfaceIndex] = $_ } }
$netIfs = @{}; Get-NetIPInterface -AddressFamily IPv4 | ForEach-Object { $netIfs[$_.InterfaceIndex] = $_ }
$netAdapters = @{}; Get-NetAdapter | ForEach-Object { $netAdapters[$_.ifIndex] = $_ }
$nics = @(Get-CimInstance Win32_NetworkAdapter -Filter "PhysicalAdapter=True" | ForEach-Object {
  $idx = [int]$_.InterfaceIndex
  $st = $netStats[$idx]
  $ip = $netIps[$idx]
  $ni = $netIfs[$idx]
  $na = $netAdapters[$idx]
  @{
    name = $_.Name
    mac = $_.MACAddress
    speedMbps = $(if($_.Speed){[math]::Round($_.Speed/1000000)}else{$null})
    ifIndex = $idx
    mtu = $(if($ni){[int]$ni.NlMtu}else{$null})
    duplex = $(if($na -and $null -ne $na.FullDuplex){if($na.FullDuplex){'full'}else{'half'}}else{''})
    operStatus = $(if($na){"$($na.Status)".ToLower()}else{''})
    inErrors = $(if($st){[int64]$st.ReceivedPacketErrors}else{0})
    outErrors = $(if($st){[int64]$st.OutboundPacketErrors}else{0})
    inDiscards = $(if($st){[int64]$st.ReceivedDiscardedPackets}else{0})
    outDiscards = $(if($st){[int64]$st.OutboundDiscardedPackets}else{0})
    inOctets = $(if($st){[int64]$st.ReceivedBytes}else{0})
    outOctets = $(if($st){[int64]$st.SentBytes}else{0})
    ipAddress = $(if($ip){$ip.IPAddress}else{''})
    prefixLength = $(if($ip){[int]$ip.PrefixLength}else{$null})
  }
})
$routes = @(Get-NetRoute -AddressFamily IPv4 | Where-Object { $_.DestinationPrefix -notlike '224.*' -and $_.DestinationPrefix -ne '255.255.255.255/32' } | Select-Object -First 120 | ForEach-Object { @{ destinationPrefix=$_.DestinationPrefix; nextHop=$_.NextHop; interfaceAlias=$_.InterfaceAlias; routeMetric=[int]$_.RouteMetric; protocol="$($_.Protocol)" } })
$arp = @(Get-NetNeighbor -AddressFamily IPv4 | Where-Object { $_.State -in 'Reachable','Stale','Permanent' } | Select-Object -First 150 | ForEach-Object { @{ ipAddress=$_.IPAddress; linkLayerAddress=$_.LinkLayerAddress; interfaceAlias=$_.InterfaceAlias } })
$sw = @(Get-ItemProperty "HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*","HKLM:\\Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*" | Where-Object { $_.DisplayName } | Select-Object -First 350 | ForEach-Object { @{ name=$_.DisplayName; version=$_.DisplayVersion; publisher=$_.Publisher; installDate=$_.InstallDate } })
$hf = @(Get-HotFix | Select-Object -First 60 | ForEach-Object { @{ id=$_.HotFixID; description=$_.Description; installedOn="$($_.InstalledOn)" } })
$svcs = @(Get-Service | Where-Object { $_.Status -eq 'Running' } | Select-Object -First 100 | ForEach-Object { @{ name=$_.Name; displayName=$_.DisplayName; state="$($_.Status)" } })
$procs = @{}; Get-Process | ForEach-Object { $procs[$_.Id] = $_ }
$socks = @(Get-NetTCPConnection | Where-Object { $_.State -in 'Listen','Established' } | Select-Object -First 150 | ForEach-Object { $p=$procs[$_.OwningProcess]; @{ protocol='tcp'; state="$($_.State)"; localAddr=$_.LocalAddress; localPort=[int]$_.LocalPort; remoteAddr=$_.RemoteAddress; remotePort=[int]$_.RemotePort; pid=[int]$_.OwningProcess; processName=$(if($p){$p.ProcessName}else{''}); processPath=$(if($p){$p.Path}else{''}) } })
$tasks = @(Get-ScheduledTask | Where-Object { $_.State -ne 'Disabled' -and $_.TaskPath -notlike '\\Microsoft\\*' } | Select-Object -First 60 | ForEach-Object { $act=$_.Actions | Select-Object -First 1; @{ name=$_.TaskName; path=$_.TaskPath; state="$($_.State)"; execute=$(if($act){$act.Execute}else{''}); trigger="Scheduled" } })
$ghosts = @(Get-Process | Where-Object { $_.Path -and $_.Path -notlike 'C:\\Windows\\*' -and $_.Path -notlike 'C:\\Program Files*' } | Select-Object -First 60 | ForEach-Object { @{ name=$_.ProcessName; version=$(if($_.FileVersionInfo){$_.FileVersionInfo.FileVersion}else{''}); path=$_.Path; kind='portable_binary'; publisher=$(if($_.Company){$_.Company}else{''}); pid=[int]$_.Id } })
$upStr = ""
if ($os.LastBootUpTime) { $span = (Get-Date) - $os.LastBootUpTime; $upStr = "$($span.Days)d $($span.Hours)h $($span.Minutes)m" }
@{
  hostname = $cs.Name
  domain = $cs.Domain
  osCaption = $os.Caption
  osVersion = $os.Version
  osBuild = $os.BuildNumber
  osArchitecture = $os.OSArchitecture
  uptime = $upStr
  manufacturer = $cs.Manufacturer
  model = $cs.Model
  serialNumber = $bios.SerialNumber
  biosVersion = $bios.SMBIOSBIOSVersion
  baseboard = $(if($bb){@{ manufacturer=$bb.Manufacturer; product=$bb.Product; serialNumber=$bb.SerialNumber }}else{$null})
  memoryBytes = [int64]$cs.TotalPhysicalMemory
  cpus = $cpus
  disks = $disks
  nics = $nics
  routes = $routes
  arp = $arp
  software = $sw
  hotfixes = $hf
  services = $svcs
  sockets = $socks
  scheduledTasks = $tasks
  ghostRuntimes = $ghosts
} | ConvertTo-Json -Depth 5 -Compress
`.trim();

  if (isLocal) {
    return inventoryBody;
  }

  return `
$ErrorActionPreference = 'SilentlyContinue'
$secPass = ConvertTo-SecureString $env:NETVOLT_WINRM_PASS -AsPlainText -Force
$cred = New-Object System.Management.Automation.PSCredential ($env:NETVOLT_WINRM_USER, $secPass)
$sb = {
${inventoryBody}
}
$invoked = $false
try {
  $res = Invoke-Command -ComputerName $env:NETVOLT_WINRM_TARGET -Credential $cred -ScriptBlock $sb -ErrorAction Stop
  if ($res) { $res; $invoked = $true }
} catch {
  $invoked = $false
}
if (-not $invoked) {
  $sess = $null
  try {
    $sess = New-CimSession -ComputerName $env:NETVOLT_WINRM_TARGET -Credential $cred -ErrorAction Stop
    $cs = Get-CimInstance Win32_ComputerSystem -CimSession $sess | Select-Object -First 1
    $os = Get-CimInstance Win32_OperatingSystem -CimSession $sess | Select-Object -First 1
    $bios = Get-CimInstance Win32_BIOS -CimSession $sess | Select-Object -First 1
    $bb = Get-CimInstance Win32_BaseBoard -CimSession $sess | Select-Object -First 1
    $cpus = @(Get-CimInstance Win32_Processor -CimSession $sess | ForEach-Object { @{ name=$_.Name; cores=$_.NumberOfCores; clockMhz=$_.MaxClockSpeed } })
    $disks = @(Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3" -CimSession $sess | ForEach-Object { @{ name=$_.DeviceID; sizeBytes=[int64]$_.Size; freeBytes=[int64]$_.FreeSpace; model=$_.VolumeName } })
    $nics = @(Get-CimInstance Win32_NetworkAdapter -Filter "PhysicalAdapter=True" -CimSession $sess | ForEach-Object { @{ name=$_.Name; mac=$_.MACAddress; speedMbps=$(if($_.Speed){[math]::Round($_.Speed/1000000)}else{$null}); ifIndex=[int]$_.InterfaceIndex } })
    $upStr = ""
    if ($os.LastBootUpTime) { $span = (Get-Date) - $os.LastBootUpTime; $upStr = "$($span.Days)d $($span.Hours)h $($span.Minutes)m" }
    @{
      hostname = $cs.Name; domain = $cs.Domain; osCaption = $os.Caption; osVersion = $os.Version; osBuild = $os.BuildNumber; osArchitecture = $os.OSArchitecture; uptime = $upStr
      manufacturer = $cs.Manufacturer; model = $cs.Model; serialNumber = $bios.SerialNumber; biosVersion = $bios.SMBIOSBIOSVersion
      baseboard = $(if($bb){@{ manufacturer=$bb.Manufacturer; product=$bb.Product; serialNumber=$bb.SerialNumber }}else{$null})
      memoryBytes = [int64]$cs.TotalPhysicalMemory; cpus = $cpus; disks = $disks; nics = $nics
      routes = @(); arp = @(); software = @(); hotfixes = @(); services = @(); sockets = @(); scheduledTasks = @(); ghostRuntimes = @()
    } | ConvertTo-Json -Depth 5 -Compress
  } finally {
    if ($sess) { Remove-CimSession $sess -ErrorAction SilentlyContinue }
  }
}
`.trim();
}
