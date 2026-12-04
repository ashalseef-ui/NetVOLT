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
          "Windows local host -> Windows remote via PowerShell WinRM (Negotiate/NTLM/HTTPS) + Full CIM/StdRegProv fallback",
          "Windows host -> Any target via WinRM HTTP/HTTPS (ports 5985/5986)",
        ]
      : [
          "Linux host -> Windows target via WinRM HTTPS Shell & WS-Management WMI (port 5986)",
          "Note: HTTP Basic (port 5985) is disabled; Kerberos/NTLM DCOM requires running NetVOLT on Windows",
        ],
    notes: isWin
      ? "Uses powershell.exe -NoProfile -NonInteractive -EncodedCommand with credentials passed via process environment."
      : "Pure-Node WinRM HTTPS WS-Management Remote Shell + WMI Enumerate/Pull active. Enable WinRM HTTPS on target Windows hosts.",
  };
}

export function encodePowerShellUtf16(script: string): string {
  return Buffer.from(script, "utf16le").toString("base64");
}

export function buildWindowsInventoryBody(): string {
  return `
$ErrorActionPreference = 'SilentlyContinue'
$cs = Get-CimInstance Win32_ComputerSystem | Select-Object -First 1
$csp = Get-CimInstance Win32_ComputerSystemProduct | Select-Object -First 1
$os = Get-CimInstance Win32_OperatingSystem | Select-Object -First 1
$tz = Get-CimInstance Win32_TimeZone | Select-Object -First 1
$bios = Get-CimInstance Win32_BIOS | Select-Object -First 1
$bb = Get-CimInstance Win32_BaseBoard | Select-Object -First 1
$cpus = @(Get-CimInstance Win32_Processor | ForEach-Object {
  @{
    name = $_.Name
    manufacturer = $_.Manufacturer
    cores = $_.NumberOfCores
    threads = $_.NumberOfLogicalProcessors
    clockMhz = $_.MaxClockSpeed
    socket = $_.SocketDesignation
    l3CacheKb = $_.L3CacheSize
  }
})
$memTotal = if ($cs.TotalPhysicalMemory) { [int64]$cs.TotalPhysicalMemory } else { 0 }
$memFree = if ($os.FreePhysicalMemory) { [int64]$os.FreePhysicalMemory * 1024 } else { $null }
$memUsed = if ($memFree -ne $null -and $memTotal -gt 0) { [math]::Max([int64]0, $memTotal - $memFree) } else { $null }
$memModules = @(Get-CimInstance Win32_PhysicalMemory | ForEach-Object {
  @{
    slot = $(if ($_.DeviceLocator) { $_.DeviceLocator } else { $_.BankLabel })
    capacityBytes = [int64]$_.Capacity
    speedMhz = $_.Speed
    manufacturer = $_.Manufacturer
    partNumber = $(if ($_.PartNumber) { "$($_.PartNumber)".Trim() } else { '' })
    serialNumber = $(if ($_.SerialNumber) { "$($_.SerialNumber)".Trim() } else { '' })
    memoryType = $_.SMBIOSMemoryType
  }
})
$disks = @(Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3" | ForEach-Object {
  @{
    name = $_.DeviceID
    sizeBytes = [int64]$_.Size
    freeBytes = [int64]$_.FreeSpace
    model = $_.VolumeName
    fileSystem = $_.FileSystem
  }
})
$physicalDisks = @(Get-CimInstance Win32_DiskDrive | ForEach-Object {
  @{
    name = $_.Model
    model = $_.Model
    serialNumber = $(if ($_.SerialNumber) { "$($_.SerialNumber)".Trim() } else { '' })
    interfaceType = $_.InterfaceType
    mediaType = $_.MediaType
    sizeBytes = [int64]$_.Size
    deviceId = $_.DeviceID
  }
})
$gpus = @(Get-CimInstance Win32_VideoController | ForEach-Object {
  @{
    name = $_.Name
    adapterRam = [int64]$_.AdapterRAM
    driverVersion = $_.DriverVersion
    videoProcessor = $_.VideoProcessor
  }
})
$netStats = @{}; Get-NetAdapterStatistics | ForEach-Object { $netStats[$_.ifIndex] = $_ }
$netIps = @{}; Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -ne '127.0.0.1' } | ForEach-Object { if (-not $netIps.ContainsKey($_.InterfaceIndex)) { $netIps[$_.InterfaceIndex] = $_ } }
$netIfs = @{}; Get-NetIPInterface -AddressFamily IPv4 | ForEach-Object { $netIfs[$_.InterfaceIndex] = $_ }
$netAdapters = @{}; Get-NetAdapter | ForEach-Object { $netAdapters[$_.ifIndex] = $_ }
$netCfg = @{}; Get-CimInstance Win32_NetworkAdapterConfiguration -Filter "IPEnabled=True" | ForEach-Object { $netCfg[[int]$_.InterfaceIndex] = $_ }
$nics = @(Get-CimInstance Win32_NetworkAdapter -Filter "PhysicalAdapter=True" | ForEach-Object {
  $idx = [int]$_.InterfaceIndex
  $st = $netStats[$idx]
  $ip = $netIps[$idx]
  $ni = $netIfs[$idx]
  $na = $netAdapters[$idx]
  $cfg = $netCfg[$idx]
  $ipAddr = $(if ($ip) { $ip.IPAddress } elseif ($cfg -and $cfg.IPAddress) { ($cfg.IPAddress | Where-Object { $_ -match '^\\d+\\.\\d+\\.\\d+\\.\\d+$' -and $_ -ne '127.0.0.1' } | Select-Object -First 1) } else { '' })
  @{
    name = $_.Name
    mac = $_.MACAddress
    speedMbps = $(if ($_.Speed) { [math]::Round($_.Speed / 1000000) } else { $null })
    ifIndex = $idx
    mtu = $(if ($ni) { [int]$ni.NlMtu } else { $null })
    duplex = $(if ($na -and $null -ne $na.FullDuplex) { if ($na.FullDuplex) { 'full' } else { 'half' } } else { '' })
    operStatus = $(if ($na) { "$($na.Status)".ToLower() } else { '' })
    inErrors = $(if ($st) { [int64]$st.ReceivedPacketErrors } else { 0 })
    outErrors = $(if ($st) { [int64]$st.OutboundPacketErrors } else { 0 })
    inDiscards = $(if ($st) { [int64]$st.ReceivedDiscardedPackets } else { 0 })
    outDiscards = $(if ($st) { [int64]$st.OutboundDiscardedPackets } else { 0 })
    inOctets = $(if ($st) { [int64]$st.ReceivedBytes } else { 0 })
    outOctets = $(if ($st) { [int64]$st.SentBytes } else { 0 })
    ipAddress = $(if ($ipAddr) { $ipAddr } else { '' })
    prefixLength = $(if ($ip) { [int]$ip.PrefixLength } else { $null })
    gateway = $(if ($cfg -and $cfg.DefaultIPGateway) { $cfg.DefaultIPGateway[0] } else { '' })
    dnsServers = $(if ($cfg -and $cfg.DNSServerSearchOrder) { @($cfg.DNSServerSearchOrder) } else { @() })
  }
})
$routes = @(Get-NetRoute -AddressFamily IPv4 | Where-Object { $_.DestinationPrefix -notlike '224.*' -and $_.DestinationPrefix -ne '255.255.255.255/32' } | Select-Object -First 150 | ForEach-Object { @{ destinationPrefix=$_.DestinationPrefix; nextHop=$_.NextHop; interfaceAlias=$_.InterfaceAlias; routeMetric=[int]$_.RouteMetric; protocol="$($_.Protocol)" } })
$arp = @(Get-NetNeighbor -AddressFamily IPv4 | Where-Object { $_.State -in 'Reachable','Stale','Permanent' } | Select-Object -First 200 | ForEach-Object { @{ ipAddress=$_.IPAddress; linkLayerAddress=$_.LinkLayerAddress; interfaceAlias=$_.InterfaceAlias } })
$seenSw = @{}
$sw = @(Get-ItemProperty "HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*","HKLM:\\Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*","Registry::HKEY_USERS\\*\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*" | Where-Object { $_.DisplayName } | ForEach-Object {
  $k = "$($_.DisplayName)|$($_.DisplayVersion)"
  if (-not $seenSw.ContainsKey($k)) {
    $seenSw[$k] = $true
    @{ name=$_.DisplayName; version=$_.DisplayVersion; publisher=$_.Publisher; installDate=$_.InstallDate }
  }
} | Select-Object -First 1500)
$appx = @(Get-AppxPackage | Where-Object { $_.Name -and -not $_.IsFramework } | Select-Object -First 350 | ForEach-Object {
  @{ name=$_.Name; version="$($_.Version)"; publisher=$_.Publisher; arch="$($_.Architecture)" }
})
$hf = @(Get-HotFix | Select-Object -First 200 | ForEach-Object { @{ id=$_.HotFixID; description=$_.Description; installedOn="$($_.InstalledOn)" } })
$svcs = @(Get-CimInstance Win32_Service | Select-Object -First 400 | ForEach-Object {
  @{ name=$_.Name; displayName=$_.DisplayName; state=$_.State; startMode=$_.StartMode; startName=$_.StartName; pathName=$_.PathName }
})
$procs = @{}; Get-Process | ForEach-Object { $procs[$_.Id] = $_ }
$socks = @(Get-NetTCPConnection | Where-Object { $_.State -in 'Listen','Established' } | Select-Object -First 250 | ForEach-Object { $p=$procs[$_.OwningProcess]; @{ protocol='tcp'; state="$($_.State)"; localAddr=$_.LocalAddress; localPort=[int]$_.LocalPort; remoteAddr=$_.RemoteAddress; remotePort=[int]$_.RemotePort; pid=[int]$_.OwningProcess; processName=$(if($p){$p.ProcessName}else{''}); processPath=$(if($p){$p.Path}else{''}) } })
$socks += @(Get-NetUDPEndpoint | Select-Object -First 80 | ForEach-Object { $p=$procs[$_.OwningProcess]; @{ protocol='udp'; state='LISTEN'; localAddr=$_.LocalAddress; localPort=[int]$_.LocalPort; remoteAddr=''; remotePort=$null; pid=[int]$_.OwningProcess; processName=$(if($p){$p.ProcessName}else{''}); processPath=$(if($p){$p.Path}else{''}) } })
$tasks = @(Get-ScheduledTask | Where-Object { $_.State -ne 'Disabled' -and $_.TaskPath -notlike '\\Microsoft\\*' } | Select-Object -First 80 | ForEach-Object { $act=$_.Actions | Select-Object -First 1; @{ name=$_.TaskName; path=$_.TaskPath; state="$($_.State)"; execute=$(if($act){$act.Execute}else{''}); trigger="Scheduled" } })
$startups = @(Get-CimInstance Win32_StartupCommand | Select-Object -First 80 | ForEach-Object { @{ name=$_.Name; command=$_.Command; location=$_.Location; user=$_.User } })
$shares = @(Get-CimInstance Win32_Share | Select-Object -First 100 | ForEach-Object { @{ name=$_.Name; path=$_.Path; description=$_.Description; shareType=$_.Type } })
$mp = Get-MpComputerStatus
$fw = @(Get-NetFirewallProfile | ForEach-Object { "$($_.Name)=$(if($_.Enabled){'On'}else{'Off'})" })
$defender = $(if ($mp -or $fw.Count -gt 0) {
  @{
    amServiceEnabled = $(if ($mp) { [bool]$mp.AMServiceEnabled } else { $null })
    realTimeProtectionEnabled = $(if ($mp) { [bool]$mp.RealTimeProtectionEnabled } else { $null })
    antivirusSignatureVersion = $(if ($mp) { $mp.AntivirusSignatureVersion } else { '' })
    firewallProfiles = ($fw -join ', ')
  }
} else { $null })
$localAdmins = @(Get-LocalGroupMember -Group "Administrators" | Select-Object -First 50 | ForEach-Object { @{ name=$_.Name; objectClass="$($_.ObjectClass)"; principalSource="$($_.PrincipalSource)" } })
$ghosts = @(Get-Process | Where-Object { $_.Path -and $_.Path -notlike 'C:\\Windows\\*' -and $_.Path -notlike 'C:\\Program Files*' } | Select-Object -First 80 | ForEach-Object { @{ name=$_.ProcessName; version=$(if($_.FileVersionInfo){$_.FileVersionInfo.FileVersion}else{''}); path=$_.Path; kind='portable_binary'; publisher=$(if($_.Company){$_.Company}else{''}); pid=[int]$_.Id } })
$upStr = ""
if ($os.LastBootUpTime) { $span = (Get-Date) - $os.LastBootUpTime; $upStr = "$($span.Days)d $($span.Hours)h $($span.Minutes)m" }
@{
  hostname = $cs.Name
  domain = $cs.Domain
  loggedOnUser = $cs.UserName
  timezone = $(if ($tz) { $tz.Caption } else { '' })
  uuid = $(if ($csp) { $csp.UUID } else { '' })
  osCaption = $os.Caption
  osVersion = $os.Version
  osBuild = $os.BuildNumber
  osArchitecture = $os.OSArchitecture
  osInstallDate = $(if ($os.InstallDate) { "$($os.InstallDate)" } else { '' })
  uptime = $upStr
  manufacturer = $cs.Manufacturer
  model = $cs.Model
  serialNumber = $bios.SerialNumber
  biosVersion = $bios.SMBIOSBIOSVersion
  baseboard = $(if($bb){@{ manufacturer=$bb.Manufacturer; product=$bb.Product; serialNumber=$bb.SerialNumber }}else{$null})
  memoryBytes = $memTotal
  memoryUsedBytes = $memUsed
  memoryFreeBytes = $memFree
  memoryModules = $memModules
  cpus = $cpus
  disks = $disks
  physicalDisks = $physicalDisks
  gpus = $gpus
  nics = $nics
  routes = $routes
  arp = $arp
  software = $sw
  appx = $appx
  hotfixes = $hf
  services = $svcs
  sockets = $socks
  scheduledTasks = $tasks
  startups = $startups
  shares = $shares
  defender = $defender
  localAdmins = $localAdmins
  ghostRuntimes = $ghosts
} | ConvertTo-Json -Depth 5 -Compress
`.trim();
}

export function buildWindowsInventoryScript(targetIp: string): string {
  if (!/^[a-zA-Z0-9.:-]+$/.test(targetIp)) {
    throw new Error("Invalid Windows target host/IP");
  }
  const isLocal =
    targetIp === "127.0.0.1" || targetIp.toLowerCase() === os.hostname().toLowerCase();

  const inventoryBody = buildWindowsInventoryBody();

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
  $useSsl = $env:NETVOLT_WINRM_HTTPS -eq '1'
  $skipCert = $env:NETVOLT_WINRM_SKIP_CERT -eq '1'
  $icArgs = @{
    ComputerName = $env:NETVOLT_WINRM_TARGET
    Credential = $cred
    ScriptBlock = $sb
    ErrorAction = 'Stop'
  }
  if ($useSsl) { $icArgs['UseSSL'] = $true }
  if ($skipCert) { $icArgs['SessionOption'] = (New-PSSessionOption -SkipCACheck -SkipCNCheck -SkipRevocationCheck) }
  $res = Invoke-Command @icArgs
  if ($res) { $res; $invoked = $true }
} catch {
  $invoked = $false
}
if (-not $invoked) {
  $sess = $null
  try {
    $sess = New-CimSession -ComputerName $env:NETVOLT_WINRM_TARGET -Credential $cred -ErrorAction Stop
    $cs = Get-CimInstance Win32_ComputerSystem -CimSession $sess | Select-Object -First 1
    $csp = Get-CimInstance Win32_ComputerSystemProduct -CimSession $sess | Select-Object -First 1
    $os = Get-CimInstance Win32_OperatingSystem -CimSession $sess | Select-Object -First 1
    $tz = Get-CimInstance Win32_TimeZone -CimSession $sess | Select-Object -First 1
    $bios = Get-CimInstance Win32_BIOS -CimSession $sess | Select-Object -First 1
    $bb = Get-CimInstance Win32_BaseBoard -CimSession $sess | Select-Object -First 1
    $cpus = @(Get-CimInstance Win32_Processor -CimSession $sess | ForEach-Object { @{ name=$_.Name; manufacturer=$_.Manufacturer; cores=$_.NumberOfCores; threads=$_.NumberOfLogicalProcessors; clockMhz=$_.MaxClockSpeed; socket=$_.SocketDesignation; l3CacheKb=$_.L3CacheSize } })
    $memTotal = if ($cs.TotalPhysicalMemory) { [int64]$cs.TotalPhysicalMemory } else { 0 }
    $memFree = if ($os.FreePhysicalMemory) { [int64]$os.FreePhysicalMemory * 1024 } else { $null }
    $memUsed = if ($memFree -ne $null -and $memTotal -gt 0) { [math]::Max([int64]0, $memTotal - $memFree) } else { $null }
    $memModules = @(Get-CimInstance Win32_PhysicalMemory -CimSession $sess | ForEach-Object { @{ slot=$(if($_.DeviceLocator){$_.DeviceLocator}else{$_.BankLabel}); capacityBytes=[int64]$_.Capacity; speedMhz=$_.Speed; manufacturer=$_.Manufacturer; partNumber=$(if($_.PartNumber){"$($_.PartNumber)".Trim()}else{''}); serialNumber=$(if($_.SerialNumber){"$($_.SerialNumber)".Trim()}else{''}); memoryType=$_.SMBIOSMemoryType } })
    $disks = @(Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3" -CimSession $sess | ForEach-Object { @{ name=$_.DeviceID; sizeBytes=[int64]$_.Size; freeBytes=[int64]$_.FreeSpace; model=$_.VolumeName; fileSystem=$_.FileSystem } })
    $physicalDisks = @(Get-CimInstance Win32_DiskDrive -CimSession $sess | ForEach-Object { @{ name=$_.Model; model=$_.Model; serialNumber=$(if($_.SerialNumber){"$($_.SerialNumber)".Trim()}else{''}); interfaceType=$_.InterfaceType; mediaType=$_.MediaType; sizeBytes=[int64]$_.Size; deviceId=$_.DeviceID } })
    $gpus = @(Get-CimInstance Win32_VideoController -CimSession $sess | ForEach-Object { @{ name=$_.Name; adapterRam=[int64]$_.AdapterRAM; driverVersion=$_.DriverVersion; videoProcessor=$_.VideoProcessor } })
    $netCfg = @{}; Get-CimInstance Win32_NetworkAdapterConfiguration -Filter "IPEnabled=True" -CimSession $sess | ForEach-Object { $netCfg[[int]$_.InterfaceIndex] = $_ }
    $nics = @(Get-CimInstance Win32_NetworkAdapter -Filter "PhysicalAdapter=True" -CimSession $sess | ForEach-Object {
      $idx = [int]$_.InterfaceIndex
      $cfg = $netCfg[$idx]
      $ipAddr = $(if ($cfg -and $cfg.IPAddress) { ($cfg.IPAddress | Where-Object { $_ -match '^\\d+\\.\\d+\\.\\d+\\.\\d+$' -and $_ -ne '127.0.0.1' } | Select-Object -First 1) } else { '' })
      @{
        name=$_.Name; mac=$_.MACAddress; speedMbps=$(if($_.Speed){[math]::Round($_.Speed/1000000)}else{$null}); ifIndex=$idx
        ipAddress=$(if($ipAddr){$ipAddr}else{''}); gateway=$(if($cfg -and $cfg.DefaultIPGateway){$cfg.DefaultIPGateway[0]}else{''}); dnsServers=$(if($cfg -and $cfg.DNSServerSearchOrder){@($cfg.DNSServerSearchOrder)}else{@()})
      }
    })
    $svcs = @(Get-CimInstance Win32_Service -CimSession $sess | Select-Object -First 400 | ForEach-Object { @{ name=$_.Name; displayName=$_.DisplayName; state=$_.State; startMode=$_.StartMode; startName=$_.StartName; pathName=$_.PathName } })
    $hf = @(Get-CimInstance Win32_QuickFixEngineering -CimSession $sess | Select-Object -First 200 | ForEach-Object { @{ id=$_.HotFixID; description=$_.Description; installedOn="$($_.InstalledOn)" } })
    $shares = @(Get-CimInstance Win32_Share -CimSession $sess | Select-Object -First 100 | ForEach-Object { @{ name=$_.Name; path=$_.Path; description=$_.Description; shareType=$_.Type } })
    $startups = @(Get-CimInstance Win32_StartupCommand -CimSession $sess | Select-Object -First 80 | ForEach-Object { @{ name=$_.Name; command=$_.Command; location=$_.Location; user=$_.User } })
    $socks = @(Get-CimInstance -Namespace root\\StandardCimv2 -ClassName MSFT_NetTCPConnection -CimSession $sess | Where-Object { $_.State -in 2,5 } | Select-Object -First 200 | ForEach-Object {
      @{ protocol='tcp'; state=$(if($_.State -eq 2){'Listen'}else{'Established'}); localAddr=$_.LocalAddress; localPort=[int]$_.LocalPort; remoteAddr=$_.RemoteAddress; remotePort=[int]$_.RemotePort; pid=[int]$_.OwningProcess; processName=''; processPath='' }
    })
    $sw = @()
    $seenSw = @{}
    $hklm = [uint32]2147483650
    foreach ($baseKey in @('SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall','SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall')) {
      $ek = Invoke-CimMethod -CimSession $sess -Namespace root\\default -ClassName StdRegProv -MethodName EnumKey -Arguments @{ hDefKey=$hklm; sSubKeyName=$baseKey }
      if ($ek.sNames) {
        foreach ($sub in $ek.sNames) {
          $sk = "$baseKey\\$sub"
          $dn = (Invoke-CimMethod -CimSession $sess -Namespace root\\default -ClassName StdRegProv -MethodName GetStringValue -Arguments @{ hDefKey=$hklm; sSubKeyName=$sk; sValueName='DisplayName' }).sValue
          if (-not $dn) { continue }
          $dv = (Invoke-CimMethod -CimSession $sess -Namespace root\\default -ClassName StdRegProv -MethodName GetStringValue -Arguments @{ hDefKey=$hklm; sSubKeyName=$sk; sValueName='DisplayVersion' }).sValue
          $pub = (Invoke-CimMethod -CimSession $sess -Namespace root\\default -ClassName StdRegProv -MethodName GetStringValue -Arguments @{ hDefKey=$hklm; sSubKeyName=$sk; sValueName='Publisher' }).sValue
          $dt = (Invoke-CimMethod -CimSession $sess -Namespace root\\default -ClassName StdRegProv -MethodName GetStringValue -Arguments @{ hDefKey=$hklm; sSubKeyName=$sk; sValueName='InstallDate' }).sValue
          $k = "$dn|$dv"
          if (-not $seenSw.ContainsKey($k)) {
            $seenSw[$k] = $true
            $sw += @{ name=$dn; version="$dv"; publisher="$pub"; installDate="$dt" }
            if ($sw.Count -ge 1500) { break }
          }
        }
      }
    }
    $upStr = ""
    if ($os.LastBootUpTime) { $span = (Get-Date) - $os.LastBootUpTime; $upStr = "$($span.Days)d $($span.Hours)h $($span.Minutes)m" }
    @{
      hostname = $cs.Name; domain = $cs.Domain; loggedOnUser = $cs.UserName; timezone = $(if($tz){$tz.Caption}else{''}); uuid = $(if($csp){$csp.UUID}else{''})
      osCaption = $os.Caption; osVersion = $os.Version; osBuild = $os.BuildNumber; osArchitecture = $os.OSArchitecture; osInstallDate = $(if($os.InstallDate){"$($os.InstallDate)"}else{''}); uptime = $upStr
      manufacturer = $cs.Manufacturer; model = $cs.Model; serialNumber = $bios.SerialNumber; biosVersion = $bios.SMBIOSBIOSVersion
      baseboard = $(if($bb){@{ manufacturer=$bb.Manufacturer; product=$bb.Product; serialNumber=$bb.SerialNumber }}else{$null})
      memoryBytes = $memTotal; memoryUsedBytes = $memUsed; memoryFreeBytes = $memFree; memoryModules = $memModules
      cpus = $cpus; disks = $disks; physicalDisks = $physicalDisks; gpus = $gpus; nics = $nics
      routes = @(); arp = @(); software = $sw; appx = @(); hotfixes = $hf; services = $svcs; sockets = $socks; scheduledTasks = @(); startups = $startups; shares = $shares; defender = $null; localAdmins = @(); ghostRuntimes = @()
    } | ConvertTo-Json -Depth 5 -Compress
  } finally {
    if ($sess) { Remove-CimSession $sess -ErrorAction SilentlyContinue }
  }
}
`.trim();
}
