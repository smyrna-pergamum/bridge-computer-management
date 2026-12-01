//! Read-only Windows inventory providers (WMI/CIM, PowerShell modules, COM).
//! Every script ends by emitting exactly one JSON document via `J`.

use crate::ps::{self, validate};
use serde_json::Value;
use std::collections::HashMap;
use std::time::Duration;

const SECS: fn(u64) -> Duration = Duration::from_secs;

pub fn query(module: &str, args: &HashMap<String, String>) -> Result<Value, String> {
    let a = |k: &str| args.get(k).map(String::as_str).unwrap_or("");
    match module {
        "overview" => ps::run_json(OVERVIEW, &[], SECS(45)),
        "health" => ps::run_json(HEALTH, &[], SECS(60)),
        "devices" => ps::run_json(DEVICES, &[], SECS(60)),
        "device_details" => {
            validate::instance_id(a("id"))?;
            ps::run_json(DEVICE_DETAILS, &[("ID", a("id"))], SECS(30))
        }
        "drivers" => ps::run_json(DRIVERS, &[], SECS(90)),
        "driver_updates" => ps::run_json(DRIVER_UPDATES, &[], SECS(240)),
        "disks" => ps::run_json(DISKS, &[], SECS(60)),
        "services" => ps::run_json(SERVICES, &[], SECS(45)),
        "service_details" => {
            validate::name(a("name"))?;
            ps::run_json(SERVICE_DETAILS, &[("NAME", a("name"))], SECS(30))
        }
        "users" => ps::run_json(USERS, &[], SECS(45)),
        "event_logs" => ps::run_json(EVENT_LOGS, &[], SECS(45)),
        "events" => {
            let log = a("log");
            if log.is_empty()
                || log.len() > 200
                || !log.chars().all(|c| c.is_alphanumeric() || " -_/.%".contains(c))
            {
                return Err(format!("Invalid log name: {log}"));
            }
            let level = match a("level") { "1" | "2" | "3" | "4" | "5" => a("level"), _ => "0" };
            let hours = a("hours").parse::<u32>().unwrap_or(168).clamp(1, 24 * 90).to_string();
            let max = a("max").parse::<u32>().unwrap_or(400).clamp(10, 5000).to_string();
            ps::run_json(EVENTS, &[("LOG", log), ("LEVEL", level), ("HOURS", &hours), ("MAX", &max)], SECS(90))
        }
        "event_summary" => ps::run_json(EVENT_SUMMARY, &[], SECS(60)),
        "tasks" => ps::run_json(TASKS, &[], SECS(60)),
        "config" => ps::run_json(CONFIG, &[], SECS(60)),
        "network" => ps::run_json(NETWORK, &[], SECS(60)),
        "firewall_rules" => ps::run_json(FIREWALL_RULES, &[], SECS(90)),
        "software" => ps::run_json(SOFTWARE, &[], SECS(90)),
        "security" => ps::run_json(SECURITY, &[], SECS(60)),
        "registry" => {
            validate::reg_path(a("path"))?;
            ps::run_json(REGISTRY, &[("PATH", a("path"))], SECS(30))
        }
        "power" => ps::run_json(POWER, &[], SECS(45)),
        "remote_probe" => {
            validate::host(a("host"))?;
            ps::run_json(REMOTE_PROBE, &[("HOST", a("host"))], SECS(45))
        }
        "remote_inventory" => {
            validate::host(a("host"))?;
            ps::run_json(REMOTE_INVENTORY, &[("HOST", a("host"))], SECS(90))
        }
        _ => Err(format!("Unknown module: {module}")),
    }
}

// ───────────────────────────── System overview ─────────────────────────────
const OVERVIEW: &str = r#"
$os = Get-CimInstance Win32_OperatingSystem
$cs = Get-CimInstance Win32_ComputerSystem
$bios = Get-CimInstance Win32_BIOS
$bb = Get-CimInstance Win32_BaseBoard
$cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$id = [Security.Principal.WindowsIdentity]::GetCurrent()
$admin = (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$fw = 'Unknown'; try { $fw = if ((RegV 'HKLM:\SYSTEM\CurrentControlSet\Control' 'PEFirmwareType') -eq 2) { 'UEFI' } else { 'Legacy BIOS' } } catch {}
$sb = RegV 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State' 'UEFISecureBootEnabled'
J ([pscustomobject]@{
  hostname = $env:COMPUTERNAME; user = $id.Name; elevated = $admin
  osCaption = $os.Caption; displayVersion = $cv.DisplayVersion; build = "$($cv.CurrentBuild).$($cv.UBR)"
  edition = $cv.EditionID; arch = $os.OSArchitecture; installDate = D $os.InstallDate; lastBoot = D $os.LastBootUpTime
  registeredOwner = $cv.RegisteredOwner; organization = $cv.RegisteredOrganization; windowsDir = $os.WindowsDirectory
  locale = (Get-Culture).Name; timezone = (Get-TimeZone).DisplayName; description = $os.Description
  manufacturer = $cs.Manufacturer; model = $cs.Model; domain = $cs.Domain; partOfDomain = $cs.PartOfDomain
  workgroup = $cs.Workgroup; domainRole = [int]$cs.DomainRole; totalMemory = [uint64]$cs.TotalPhysicalMemory
  systemType = $cs.SystemType; hypervisor = $cs.HypervisorPresent; systemFamily = $cs.SystemFamily
  biosVendor = $bios.Manufacturer; biosVersion = $bios.SMBIOSBIOSVersion; biosDate = D $bios.ReleaseDate
  serial = $bios.SerialNumber; board = "$($bb.Manufacturer) $($bb.Product)".Trim(); firmware = $fw; secureBoot = $sb
  cpus = @(Get-CimInstance Win32_Processor | ForEach-Object { [pscustomobject]@{
    name = "$($_.Name)".Trim(); cores = $_.NumberOfCores; threads = $_.NumberOfLogicalProcessors; maxClock = $_.MaxClockSpeed
    socket = $_.SocketDesignation; l2 = $_.L2CacheSize; l3 = $_.L3CacheSize; virtualization = $_.VirtualizationFirmwareEnabled; manufacturer = $_.Manufacturer } })
  gpus = @(Get-CimInstance Win32_VideoController | ForEach-Object { [pscustomobject]@{
    name = $_.Name; driverVersion = $_.DriverVersion; driverDate = D $_.DriverDate; vram = [uint64]$_.AdapterRAM
    resolution = if ($_.CurrentHorizontalResolution) { "$($_.CurrentHorizontalResolution) x $($_.CurrentVerticalResolution)" } else { $null }
    refresh = $_.CurrentRefreshRate; status = $_.Status } })
  memory = @(Get-CimInstance Win32_PhysicalMemory | ForEach-Object { [pscustomobject]@{
    slot = $_.DeviceLocator; bank = $_.BankLabel; capacity = [uint64]$_.Capacity; speed = $_.ConfiguredClockSpeed
    manufacturer = "$($_.Manufacturer)".Trim(); part = "$($_.PartNumber)".Trim(); formFactor = $_.FormFactor } })
  slotsTotal = (Get-CimInstance Win32_PhysicalMemoryArray | Measure-Object -Property MemoryDevices -Sum).Sum
  monitors = @(Get-CimInstance -Namespace root\wmi WmiMonitorID | ForEach-Object {
    $n = ($_.UserFriendlyName | Where-Object { $_ -ne 0 } | ForEach-Object { [char]$_ }) -join ''
    $m = ($_.ManufacturerName | Where-Object { $_ -ne 0 } | ForEach-Object { [char]$_ }) -join ''
    [pscustomobject]@{ name = $n; manufacturer = $m; year = $_.YearOfManufacture } })
})
"#;

const HEALTH: &str = r#"
$checks = New-Object System.Collections.ArrayList
function Add($id, $name, $state, $detail) { [void]$checks.Add([pscustomobject]@{ id = $id; name = $name; state = $state; detail = $detail }) }
try { $mp = Get-MpComputerStatus -ErrorAction Stop
  if ($mp.RealTimeProtectionEnabled) { Add 'defender' 'Microsoft Defender' 'ok' "Real-time protection on · signatures $((Get-Date) - $mp.AntivirusSignatureLastUpdated | ForEach-Object { [int]$_.TotalDays }) day(s) old" }
  else { Add 'defender' 'Microsoft Defender' 'bad' 'Real-time protection is off' }
} catch { $av = @(Get-CimInstance -Namespace root\SecurityCenter2 AntiVirusProduct)
  if ($av.Count) { Add 'defender' 'Antivirus' 'ok' (($av | ForEach-Object displayName) -join ', ') } else { Add 'defender' 'Antivirus' 'warn' 'Status unavailable' } }
$fp = @(Get-NetFirewallProfile); $off = @($fp | Where-Object { -not $_.Enabled })
if ($fp.Count -eq 0) { Add 'firewall' 'Windows Firewall' 'warn' 'Status unavailable' }
elseif ($off.Count) { Add 'firewall' 'Windows Firewall' 'bad' ("Disabled: " + (($off | ForEach-Object Name) -join ', ')) }
else { Add 'firewall' 'Windows Firewall' 'ok' 'All profiles enabled' }
$pend = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
if ($pend) { Add 'reboot' 'Pending restart' 'warn' 'A restart is required to finish updates' } else { Add 'reboot' 'Pending restart' 'ok' 'No restart pending' }
$bad = @(Get-CimInstance Win32_PnPEntity | Where-Object { $_.ConfigManagerErrorCode -ne 0 -and $_.ConfigManagerErrorCode -ne 22 -and $_.ConfigManagerErrorCode -ne 45 })
if ($bad.Count) { Add 'devices' 'Device status' 'warn' "$($bad.Count) device(s) report a problem" } else { Add 'devices' 'Device status' 'ok' 'All present devices working' }
$svc = @(Get-CimInstance Win32_Service -Filter "StartMode='Auto' AND State<>'Running'" | Where-Object { -not ((Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\$($_.Name)" -ErrorAction SilentlyContinue).DelayedAutostart) -and $_.Name -notmatch 'sppsvc|RemoteRegistry|gupdate|edgeupdate|MapsBroker|TrustedInstaller|WbioSrvc|CDPSvc|tiledatamodelsvc|clr_optimization|ShellHWDetection|BITS|wuauserv|DoSvc' })
if ($svc.Count) { Add 'services' 'Automatic services' 'warn' ("Stopped: " + (($svc | Select-Object -First 4 | ForEach-Object Name) -join ', ')) } else { Add 'services' 'Automatic services' 'ok' 'All automatic services running' }
$pd = @(Get-PhysicalDisk | Where-Object { $_.HealthStatus -ne 'Healthy' -and $_.HealthStatus -ne 0 })
if ($pd.Count) { Add 'disks' 'Disk health' 'bad' "$($pd.Count) disk(s) not healthy" } else { Add 'disks' 'Disk health' 'ok' 'All physical disks healthy' }
$low = @(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' | Where-Object { $_.Size -gt 0 -and ($_.FreeSpace / $_.Size) -lt 0.1 })
if ($low.Count) { Add 'space' 'Free space' 'warn' ("Below 10%: " + (($low | ForEach-Object DeviceID) -join ', ')) } else { Add 'space' 'Free space' 'ok' 'All fixed volumes above 10% free' }
$ev = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; Level = 1, 2; StartTime = (Get-Date).AddHours(-24) } -MaxEvents 500)
$crit = @($ev | Where-Object Level -eq 1).Count
if ($crit) { Add 'events' 'System events (24h)' 'bad' "$crit critical, $($ev.Count - $crit) error(s)" } elseif ($ev.Count -gt 10) { Add 'events' 'System events (24h)' 'warn' "$($ev.Count) error(s)" } else { Add 'events' 'System events (24h)' 'ok' "$($ev.Count) error(s)" }
$lastUpd = $null; try { $lastUpd = (New-Object -ComObject Microsoft.Update.AutoUpdate).Results.LastInstallationSuccessDate } catch {}
if ($lastUpd -and ((Get-Date) - $lastUpd).TotalDays -gt 45) { Add 'updates' 'Windows Update' 'warn' "Last successful install $([int]((Get-Date) - $lastUpd).TotalDays) days ago" }
elseif ($lastUpd) { Add 'updates' 'Windows Update' 'ok' "Last install $(([datetime]$lastUpd).ToString('yyyy-MM-dd'))" } else { Add 'updates' 'Windows Update' 'warn' 'Status unavailable' }
J @($checks)
"#;

// ───────────────────────────── Devices & drivers ─────────────────────────────
const DEVICES: &str = r#"
J @(Get-PnpDevice | ForEach-Object { [pscustomobject]@{
  name = if ($_.FriendlyName) { $_.FriendlyName } else { $_.Name }; class = $_.Class; status = [string]$_.Status
  present = $_.Present; manufacturer = $_.Manufacturer; id = $_.InstanceId; problem = [int]$_.ConfigManagerErrorCode
  service = $_.Service; classGuid = $_.ClassGuid } })
"#;

const DEVICE_DETAILS: &str = r#"
$keys = 'DEVPKEY_Device_DriverVersion','DEVPKEY_Device_DriverDate','DEVPKEY_Device_DriverProvider','DEVPKEY_Device_DriverInfPath',
  'DEVPKEY_Device_LocationInfo','DEVPKEY_Device_LocationPaths','DEVPKEY_Device_Parent','DEVPKEY_Device_HardwareIds','DEVPKEY_Device_CompatibleIds',
  'DEVPKEY_Device_InstallDate','DEVPKEY_Device_FirstInstallDate','DEVPKEY_Device_LastArrivalDate','DEVPKEY_Device_BusReportedDeviceDesc',
  'DEVPKEY_Device_EnumeratorName','DEVPKEY_Device_PowerData','DEVPKEY_Device_Siblings','DEVPKEY_Device_Children','DEVPKEY_Device_ProblemCode'
$props = [ordered]@{}
Get-PnpDeviceProperty -InstanceId $env:PB_ID -KeyName $keys | ForEach-Object {
  $v = $_.Data; if ($v -is [datetime]) { $v = D $v } elseif ($v -is [array]) { $v = ($v | ForEach-Object { "$_" }) -join "`n" } elseif ($v -is [byte[]]) { $v = "(binary)" }
  $props[($_.KeyName -replace '^DEVPKEY_Device_', '')] = "$v" }
J ([pscustomobject]$props)
"#;

const DRIVERS: &str = r#"
J @(Get-CimInstance Win32_PnPSignedDriver | Where-Object { $_.DeviceName } | ForEach-Object { [pscustomobject]@{
  device = $_.DeviceName; class = $_.DeviceClass; version = $_.DriverVersion; date = D $_.DriverDate
  provider = $_.DriverProviderName; inf = $_.InfName; signed = $_.IsSigned; signer = $_.Signer
  manufacturer = $_.Manufacturer; id = $_.DeviceID; friendly = $_.FriendlyName } })
"#;

const DRIVER_UPDATES: &str = r#"
$s = New-Object -ComObject Microsoft.Update.Session
$r = $s.CreateUpdateSearcher().Search("IsInstalled=0 and Type='Driver'")
J @($r.Updates | ForEach-Object { [pscustomobject]@{ title = $_.Title; model = $_.DriverModel; provider = $_.DriverProvider
  manufacturer = $_.DriverManufacturer; class = $_.DriverClass; date = D $_.DriverVerDate; size = [uint64]$_.MaxDownloadSize } })
"#;

// ───────────────────────────── Disks ─────────────────────────────
const DISKS: &str = r#"
$phys = @{}; Get-PhysicalDisk | ForEach-Object { $phys["$($_.DeviceId)"] = $_ }
$rel = @{}; Get-PhysicalDisk | ForEach-Object { try { $c = $_ | Get-StorageReliabilityCounter -ErrorAction Stop; $rel["$($_.DeviceId)"] = $c } catch {} }
$disks = @(Get-Disk | ForEach-Object { $p = $phys["$($_.Number)"]; $c = $rel["$($_.Number)"]; [pscustomobject]@{
  number = $_.Number; name = $_.FriendlyName; serial = "$($_.SerialNumber)".Trim(); bus = [string]$_.BusType; style = [string]$_.PartitionStyle
  size = [uint64]$_.Size; allocated = [uint64]$_.AllocatedSize; health = [string]$_.HealthStatus; status = [string]$_.OperationalStatus
  boot = $_.IsBoot; system = $_.IsSystem; offline = $_.IsOffline; readOnly = $_.IsReadOnly; media = if ($p) { [string]$p.MediaType } else { $null }
  firmware = $_.FirmwareVersion; temperature = if ($c) { $c.Temperature } else { $null }; wear = if ($c) { $c.Wear } else { $null }
  powerOnHours = if ($c) { $c.PowerOnHours } else { $null }; readErrors = if ($c) { $c.ReadErrorsTotal } else { $null } } })
$parts = @(Get-Partition | ForEach-Object { [pscustomobject]@{
  disk = $_.DiskNumber; number = $_.PartitionNumber; letter = if ($_.DriveLetter -and $_.DriveLetter -ne [char]0) { [string]$_.DriveLetter } else { $null }
  offset = [uint64]$_.Offset; size = [uint64]$_.Size; type = [string]$_.Type; boot = $_.IsBoot; system = $_.IsSystem
  active = $_.IsActive; hidden = $_.IsHidden; guid = $_.Guid } })
$vols = @(Get-Volume | ForEach-Object { [pscustomobject]@{
  letter = if ($_.DriveLetter) { [string]$_.DriveLetter } else { $null }; label = $_.FileSystemLabel; fs = $_.FileSystem
  type = [string]$_.DriveType; health = [string]$_.HealthStatus; size = [uint64]$_.Size; free = [uint64]$_.SizeRemaining
  path = $_.Path; dedup = [string]$_.DedupMode } })
if ($disks.Count -eq 0) { $disks = @(Get-CimInstance Win32_DiskDrive | ForEach-Object { [pscustomobject]@{ number = $_.Index; name = $_.Model; serial = "$($_.SerialNumber)".Trim(); bus = $_.InterfaceType; size = [uint64]$_.Size; health = $_.Status; status = $_.Status; media = $_.MediaType } }) }
J ([pscustomobject]@{ disks = $disks; partitions = $parts; volumes = $vols })
"#;

// ───────────────────────────── Services ─────────────────────────────
const SERVICES: &str = r#"
J @(Get-CimInstance Win32_Service | ForEach-Object {
  $delayed = (RegV "HKLM:\SYSTEM\CurrentControlSet\Services\$($_.Name)" 'DelayedAutostart') -eq 1
  [pscustomobject]@{ name = $_.Name; display = $_.DisplayName; state = $_.State; start = if ($delayed -and $_.StartMode -eq 'Auto') { 'Auto (Delayed)' } else { $_.StartMode }
    account = $_.StartName; path = $_.PathName; pid = $_.ProcessId; description = $_.Description; type = $_.ServiceType; canStop = $_.AcceptStop } })
"#;

const SERVICE_DETAILS: &str = r#"
$s = Get-Service -Name $env:PB_NAME
$fail = (& sc.exe qfailure $env:PB_NAME 2>$null) -join "`n"
$sd = (& sc.exe sdshow $env:PB_NAME 2>$null) -join ''
J ([pscustomobject]@{ dependsOn = @($s.ServicesDependedOn | ForEach-Object Name); dependents = @($s.DependentServices | ForEach-Object Name)
  recovery = $fail.Trim(); sddl = $sd.Trim(); image = (RegV "HKLM:\SYSTEM\CurrentControlSet\Services\$env:PB_NAME" 'ImagePath') })
"#;

// ───────────────────────────── Users & groups ─────────────────────────────
const USERS: &str = r#"
$users = @(Get-LocalUser | ForEach-Object { [pscustomobject]@{ name = $_.Name; fullName = $_.FullName; enabled = $_.Enabled
  lastLogon = D $_.LastLogon; passwordLastSet = D $_.PasswordLastSet; passwordRequired = $_.PasswordRequired
  passwordExpires = D $_.PasswordExpires; canChangePassword = $_.UserMayChangePassword; accountExpires = D $_.AccountExpires
  sid = "$($_.SID)"; description = $_.Description; source = [string]$_.PrincipalSource } })
$groups = @(Get-LocalGroup | ForEach-Object { $g = $_; $m = @()
  try { $m = @(Get-LocalGroupMember -Group $g -ErrorAction Stop | ForEach-Object { [pscustomobject]@{ name = $_.Name; type = [string]$_.ObjectClass; source = [string]$_.PrincipalSource } }) }
  catch { try { $m = @(([ADSI]"WinNT://./$($g.Name),group").psbase.Invoke('Members') | ForEach-Object { [pscustomobject]@{ name = $_.GetType().InvokeMember('Name', 'GetProperty', $null, $_, $null); type = 'Unknown'; source = '' } }) } catch {} }
  [pscustomobject]@{ name = $g.Name; description = $g.Description; sid = "$($g.SID)"; members = $m } })
$policy = [ordered]@{}; (& net.exe accounts 2>$null) | ForEach-Object { if ($_ -match '^(.+?):\s{2,}(.+)$') { $policy[$Matches[1].Trim()] = $Matches[2].Trim() } }
J ([pscustomobject]@{ users = $users; groups = $groups; policy = [pscustomobject]$policy; sessions = @((& quser.exe 2>$null) | Select-Object -Skip 1 | ForEach-Object { "$_".Trim() }) })
"#;

// ───────────────────────────── Event viewer ─────────────────────────────
const EVENT_LOGS: &str = r#"
J @(Get-WinEvent -ListLog * | Where-Object { $_.RecordCount -gt 0 -or $_.LogName -in 'Application','System','Security','Setup' } | Sort-Object @{ e = { $_.LogName -notin 'Application','Security','Setup','System' } }, LogName | ForEach-Object {
  [pscustomobject]@{ name = $_.LogName; records = $_.RecordCount; size = [uint64]$_.FileSize; max = [uint64]$_.MaximumSizeInBytes; enabled = $_.IsEnabled; mode = [string]$_.LogMode; lastWrite = D $_.LastWriteTime } })
"#;

const EVENTS: &str = r#"
$f = @{ LogName = $env:PB_LOG; StartTime = (Get-Date).AddHours(-[int]$env:PB_HOURS) }
if ([int]$env:PB_LEVEL -gt 0) { $f.Level = [int]$env:PB_LEVEL }
$ev = @(); try { $ev = @(Get-WinEvent -FilterHashtable $f -MaxEvents ([int]$env:PB_MAX) -ErrorAction Stop) } catch { if ("$($_.FullyQualifiedErrorId)" -notmatch 'NoMatchingEventsFound') { throw } }
J @($ev | ForEach-Object { $msg = "$($_.Message)"; if ($msg.Length -gt 4000) { $msg = $msg.Substring(0, 4000) + ' …' }
  [pscustomobject]@{ time = D $_.TimeCreated; id = $_.Id; level = [int]$_.Level; levelName = $_.LevelDisplayName; provider = $_.ProviderName
    task = $_.TaskDisplayName; record = $_.RecordId; machine = $_.MachineName; user = "$($_.UserId)"; keywords = (@($_.KeywordsDisplayNames) -join ', '); message = $msg } })
"#;

const EVENT_SUMMARY: &str = r#"
$since = (Get-Date).AddHours(-24)
$ev = @(Get-WinEvent -FilterHashtable @{ LogName = 'System', 'Application'; Level = 1, 2, 3; StartTime = $since } -MaxEvents 5000)
$hours = @(0..23 | ForEach-Object { $h = $since.AddHours($_); $w = @($ev | Where-Object { $_.TimeCreated -ge $h -and $_.TimeCreated -lt $h.AddHours(1) })
  [pscustomobject]@{ hour = D $h; critical = @($w | Where-Object Level -eq 1).Count; error = @($w | Where-Object Level -eq 2).Count; warning = @($w | Where-Object Level -eq 3).Count } })
$top = @($ev | Group-Object ProviderName | Sort-Object Count -Descending | Select-Object -First 8 | ForEach-Object { [pscustomobject]@{ provider = $_.Name; count = $_.Count } })
J ([pscustomobject]@{ hours = $hours; top = $top; critical = @($ev | Where-Object Level -eq 1).Count; error = @($ev | Where-Object Level -eq 2).Count; warning = @($ev | Where-Object Level -eq 3).Count })
"#;

// ───────────────────────────── Task scheduler (COM) ─────────────────────────────
const TASKS: &str = r#"
$svc = New-Object -ComObject Schedule.Service; $svc.Connect()
$out = New-Object System.Collections.ArrayList
$tt = @{ 0 = 'Event'; 1 = 'Once'; 2 = 'Daily'; 3 = 'Weekly'; 4 = 'Monthly'; 5 = 'Monthly (DOW)'; 6 = 'Idle'; 7 = 'Registration'; 8 = 'Boot'; 9 = 'Logon'; 11 = 'Session change'; 12 = 'Custom' }
$st = @{ 0 = 'Unknown'; 1 = 'Disabled'; 2 = 'Queued'; 3 = 'Ready'; 4 = 'Running' }
function Walk($f) {
  foreach ($t in $f.GetTasks(1)) { $d = $t.Definition
    $acts = @($d.Actions | ForEach-Object { if ($_.Type -eq 0) { ("$($_.Path) $($_.Arguments)").Trim() } elseif ($_.Type -eq 5) { "COM handler $($_.ClassId)" } else { "Action type $($_.Type)" } })
    $trs = @($d.Triggers | ForEach-Object { $n = $tt[[int]$_.Type]; if (-not $n) { $n = "Type $($_.Type)" }; if ($_.StartBoundary) { "$n · $($_.StartBoundary)" } else { $n } })
    [void]$out.Add([pscustomobject]@{ name = $t.Name; path = $t.Path; folder = $f.Path; state = $st[[int]$t.State]; enabled = $t.Enabled
      lastRun = D $t.LastRunTime; nextRun = D $t.NextRunTime; lastResult = ('0x{0:X}' -f $t.LastTaskResult); author = $d.RegistrationInfo.Author
      description = $d.RegistrationInfo.Description; actions = ($acts -join ' | '); triggers = ($trs -join ' | '); runAs = $d.Principal.UserId
      highest = ($d.Principal.RunLevel -eq 1); hidden = $d.Settings.Hidden; missed = $t.NumberOfMissedRuns }) }
  foreach ($s in $f.GetFolders(1)) { Walk $s } }
Walk ($svc.GetFolder('\'))
J @($out)
"#;

// ───────────────────────────── Computer configuration ─────────────────────────────
const CONFIG: &str = r#"
$cs = Get-CimInstance Win32_ComputerSystem; $os = Get-CimInstance Win32_OperatingSystem
$rdp = (RegV 'HKLM:\System\CurrentControlSet\Control\Terminal Server' 'fDenyTSConnections') -eq 0
$nla = (RegV 'HKLM:\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' 'UserAuthentication') -eq 1
$time = ((& w32tm.exe /query /status 2>$null) | Where-Object { $_ -match ':' } | ForEach-Object { "$_".Trim() })
$src = ((& w32tm.exe /query /source 2>$null) -join '').Trim()
$pf = @(Get-CimInstance Win32_PageFileUsage | ForEach-Object { [pscustomobject]@{ name = $_.Name; allocated = $_.AllocatedBaseSize; current = $_.CurrentUsage; peak = $_.PeakUsage } })
$auto = $cs.AutomaticManagedPagefile
$rec = Get-CimInstance Win32_OSRecoveryConfiguration
$sysEnv = @([Environment]::GetEnvironmentVariables('Machine').GetEnumerator() | Sort-Object Key | ForEach-Object { [pscustomobject]@{ scope = 'System'; name = $_.Key; value = "$($_.Value)" } })
$usrEnv = @([Environment]::GetEnvironmentVariables('User').GetEnumerator() | Sort-Object Key | ForEach-Object { [pscustomobject]@{ scope = 'User'; name = $_.Key; value = "$($_.Value)" } })
$rp = @(); try { $rp = @(Get-ComputerRestorePoint -ErrorAction Stop | ForEach-Object { [pscustomobject]@{ seq = $_.SequenceNumber; description = $_.Description; time = D ([Management.ManagementDateTimeConverter]::ToDateTime($_.CreationTime)); type = $_.RestorePointType } }) } catch {}
# Win32_OptionalFeature is fast and needs no elevation; Get-WindowsOptionalFeature -Online can take minutes when elevated.
$feat = @(); try { $feat = @(Get-CimInstance Win32_OptionalFeature -Filter 'InstallState = 1' -ErrorAction Stop | ForEach-Object Name | Sort-Object) } catch {}
J ([pscustomobject]@{
  hostname = $env:COMPUTERNAME; dnsHostname = $cs.DNSHostName; domain = $cs.Domain; partOfDomain = $cs.PartOfDomain; workgroup = $cs.Workgroup
  description = $os.Description; primaryDnsSuffix = (RegV 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters' 'Domain')
  rdpEnabled = $rdp; rdpNla = $nla; timeSource = $src; timeStatus = $time; timezone = (Get-TimeZone).DisplayName
  pagefiles = $pf; pagefileAuto = $auto; crashDump = $rec.DebugInfoType; autoReboot = $rec.AutoReboot; dumpFile = $rec.DebugFilePath
  environment = @($sysEnv + $usrEnv); restorePoints = $rp; features = $feat
  uptimeSince = D $os.LastBootUpTime; locale = (Get-Culture).Name; uiLanguage = (Get-UICulture).Name
})
"#;

// ───────────────────────────── Network ─────────────────────────────
const NETWORK: &str = r#"
$ips = @(Get-NetIPAddress); $dns = @(Get-DnsClientServerAddress); $gw = @(Get-NetRoute -DestinationPrefix '0.0.0.0/0', '::/0')
$prof = @{}; Get-NetConnectionProfile | ForEach-Object { $prof[[int]$_.InterfaceIndex] = $_ }
$dhcp = @{}; Get-NetIPInterface -AddressFamily IPv4 | ForEach-Object { $dhcp[[int]$_.ifIndex] = [string]$_.Dhcp }
$adapters = @(Get-NetAdapter -IncludeHidden:$false | ForEach-Object { $i = [int]$_.ifIndex; $p = $prof[$i]; [pscustomobject]@{
  name = $_.Name; description = $_.InterfaceDescription; status = [string]$_.Status; speed = $_.LinkSpeed; mac = $_.MacAddress; index = $i
  media = [string]$_.MediaType; physical = $_.HardwareInterface; virtual = $_.Virtual; driver = $_.DriverVersion; mtu = $_.MtuSize
  ipv4 = @($ips | Where-Object { $_.InterfaceIndex -eq $i -and $_.AddressFamily -eq 2 } | ForEach-Object { "$($_.IPAddress)/$($_.PrefixLength)" })
  ipv6 = @($ips | Where-Object { $_.InterfaceIndex -eq $i -and $_.AddressFamily -eq 23 } | ForEach-Object { "$($_.IPAddress)/$($_.PrefixLength)" })
  dns = @($dns | Where-Object { $_.InterfaceIndex -eq $i } | ForEach-Object { $_.ServerAddresses } | Select-Object -Unique)
  gateway = @($gw | Where-Object { $_.InterfaceIndex -eq $i } | ForEach-Object NextHop | Select-Object -Unique)
  dhcp = $dhcp[$i]; profile = if ($p) { $p.Name } else { $null }; category = if ($p) { [string]$p.NetworkCategory } else { $null }
  connectivity = if ($p) { [string]$p.IPv4Connectivity } else { $null } } })
$fw = @(Get-NetFirewallProfile | ForEach-Object { [pscustomobject]@{ name = $_.Name; enabled = [bool]$_.Enabled; inbound = [string]$_.DefaultInboundAction; outbound = [string]$_.DefaultOutboundAction; log = $_.LogFileName } })
$procs = @{}; Get-Process | ForEach-Object { $procs[$_.Id] = $_.ProcessName }
$tcp = @(Get-NetTCPConnection -State Listen, Established | ForEach-Object { [pscustomobject]@{ proto = 'TCP'; local = "$($_.LocalAddress):$($_.LocalPort)"; remote = "$($_.RemoteAddress):$($_.RemotePort)"; state = [string]$_.State; pid = $_.OwningProcess; process = $procs[[int]$_.OwningProcess] } })
$udp = @(Get-NetUDPEndpoint | Select-Object -First 300 | ForEach-Object { [pscustomobject]@{ proto = 'UDP'; local = "$($_.LocalAddress):$($_.LocalPort)"; remote = '*:*'; state = 'Listen'; pid = $_.OwningProcess; process = $procs[[int]$_.OwningProcess] } })
$routes = @(Get-NetRoute -AddressFamily IPv4 | Sort-Object RouteMetric | Select-Object -First 200 | ForEach-Object { [pscustomobject]@{ destination = $_.DestinationPrefix; nextHop = $_.NextHop; interface = $_.InterfaceAlias; metric = $_.RouteMetric } })
$cache = @(Get-DnsClientCache | Select-Object -First 300 | ForEach-Object { [pscustomobject]@{ name = $_.Entry; type = [string]$_.Type; data = $_.Data; ttl = $_.TimeToLive } })
$proxy = RegV 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' 'ProxyServer'
$proxyOn = (RegV 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' 'ProxyEnable') -eq 1
$shares = @(Get-SmbShare | ForEach-Object { [pscustomobject]@{ name = $_.Name; path = $_.Path; description = $_.Description; special = $_.Special } })
J ([pscustomobject]@{ adapters = $adapters; firewall = $fw; connections = @($tcp + $udp); routes = $routes; dnsCache = $cache; proxy = $proxy; proxyEnabled = $proxyOn; shares = $shares })
"#;

const FIREWALL_RULES: &str = r#"
J @(Get-NetFirewallRule | ForEach-Object { [pscustomobject]@{ name = $_.Name; display = $_.DisplayName; group = $_.DisplayGroup
  direction = [string]$_.Direction; action = [string]$_.Action; enabled = ("$($_.Enabled)" -eq 'True'); profile = [string]$_.Profile; source = [string]$_.PolicyStoreSourceType } })
"#;

// ───────────────────────────── Software ─────────────────────────────
const SOFTWARE: &str = r#"
$roots = @(
  @{ p = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'; s = 'Machine'; a = '64-bit'; r = 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall' },
  @{ p = 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall'; s = 'Machine'; a = '32-bit'; r = 'HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall' },
  @{ p = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'; s = 'User'; a = ''; r = 'HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall' })
$apps = foreach ($root in $roots) { Get-ChildItem -LiteralPath $root.p | ForEach-Object { $v = Get-ItemProperty -LiteralPath $_.PSPath
  if ($v.DisplayName -and $v.SystemComponent -ne 1 -and -not $v.ParentKeyName) { [pscustomobject]@{
    name = $v.DisplayName; version = $v.DisplayVersion; publisher = $v.Publisher; installDate = $v.InstallDate
    size = if ($v.EstimatedSize) { [uint64]$v.EstimatedSize * 1024 } else { $null }; location = $v.InstallLocation
    uninstall = [bool]$v.UninstallString; quiet = [bool]$v.QuietUninstallString; scope = $root.s; arch = $root.a
    key = "$($root.r)\$($_.PSChildName)"; msi = ($v.WindowsInstaller -eq 1); help = $v.HelpLink; source = $v.InstallSource } } } }
$store = @(); try { $store = @(Get-AppxPackage | Where-Object { -not $_.IsFramework } | ForEach-Object { [pscustomobject]@{ name = $_.Name; version = "$($_.Version)"; publisher = ($_.Publisher -replace '^CN=([^,]+).*', '$1'); arch = [string]$_.Architecture; signature = [string]$_.SignatureKind; location = $_.InstallLocation; family = $_.PackageFamilyName; nonRemovable = $_.NonRemovable } }) } catch {}
$startup = @(Get-CimInstance Win32_StartupCommand | ForEach-Object { [pscustomobject]@{ name = $_.Name; command = $_.Command; location = $_.Location; user = $_.User } })
$hot = @(Get-HotFix | Sort-Object { try { [datetime]$_.InstalledOn } catch { [datetime]::MinValue } } -Descending | ForEach-Object { [pscustomobject]@{ id = $_.HotFixID; description = $_.Description; installedOn = D $_.InstalledOn; by = $_.InstalledBy } })
$wg = $null; if (Get-Command winget.exe -ErrorAction SilentlyContinue) { $wg = 'available' }
J ([pscustomobject]@{ apps = @($apps | Sort-Object name); store = $store; startup = $startup; hotfixes = $hot; winget = $wg })
"#;

// ───────────────────────────── Security ─────────────────────────────
const SECURITY: &str = r#"
$mp = $null; try { $mp = Get-MpComputerStatus -ErrorAction Stop } catch {}
$def = if ($mp) { [pscustomobject]@{ service = $mp.AMServiceEnabled; antivirus = $mp.AntivirusEnabled; realtime = $mp.RealTimeProtectionEnabled
  behavior = $mp.BehaviorMonitorEnabled; ioav = $mp.IoavProtectionEnabled; network = $mp.NISEnabled; tamper = $mp.IsTamperProtected
  signatureVersion = $mp.AntivirusSignatureVersion; signatureUpdated = D $mp.AntivirusSignatureLastUpdated; engine = $mp.AMEngineVersion
  product = $mp.AMProductVersion; quickScan = D $mp.QuickScanEndTime; fullScan = D $mp.FullScanEndTime; mode = [string]$mp.AMRunningMode } } else { $null }
$threats = @(); try { $threats = @(Get-MpThreatDetection -ErrorAction Stop | Sort-Object InitialDetectionTime -Descending | Select-Object -First 25 | ForEach-Object { [pscustomobject]@{ id = $_.ThreatID; time = D $_.InitialDetectionTime; resources = (@($_.Resources) -join '; '); action = $_.ActionSuccess; process = $_.ProcessName } }) } catch {}
$av = @(Get-CimInstance -Namespace root\SecurityCenter2 AntiVirusProduct | ForEach-Object { $st = [int]$_.productState
  [pscustomobject]@{ name = $_.displayName; enabled = (($st -shr 12) -band 0xF) -eq 1; upToDate = (($st -shr 4) -band 0xF) -eq 0; path = $_.pathToSignedProductExe } })
$pol = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
$uac = [pscustomobject]@{ enabled = (RegV $pol 'EnableLUA') -eq 1; consentAdmin = RegV $pol 'ConsentPromptBehaviorAdmin'; consentUser = RegV $pol 'ConsentPromptBehaviorUser'; secureDesktop = (RegV $pol 'PromptOnSecureDesktop') -eq 1 }
$sh = New-Object -ComObject Shell.Application
$blmap = @{ 0 = 'Not encryptable'; 1 = 'On'; 2 = 'Off'; 3 = 'Encrypting'; 4 = 'Decrypting'; 5 = 'Suspended'; 6 = 'On (locked)'; 8 = 'Waiting for activation' }
$bl = @(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' | ForEach-Object { $v = $null; try { $v = $sh.NameSpace("$($_.DeviceID)\").Self.ExtendedProperty('System.Volume.BitLockerProtection') } catch {}
  $txt = if ($null -eq $v) { 'Unknown' } elseif ($blmap.ContainsKey([int]$v)) { $blmap[[int]$v] } else { "State $v" }
  [pscustomobject]@{ drive = $_.DeviceID; state = $txt; raw = $v } })
try { $bv = @(Get-BitLockerVolume -ErrorAction Stop); foreach ($b in $bl) { $m = $bv | Where-Object MountPoint -eq $b.drive; if ($m) { $b | Add-Member -NotePropertyName percent -NotePropertyValue $m.EncryptionPercentage; $b | Add-Member -NotePropertyName method -NotePropertyValue ([string]$m.EncryptionMethod); $b | Add-Member -NotePropertyName protectors -NotePropertyValue ((@($m.KeyProtector) | ForEach-Object { [string]$_.KeyProtectorType }) -join ', ') } } } catch {}
$tpm = $null; try { $t = Get-Tpm -ErrorAction Stop; $tpm = [pscustomobject]@{ present = $t.TpmPresent; ready = $t.TpmReady; enabled = $t.TpmEnabled; activated = $t.TpmActivated; owned = $t.TpmOwned } } catch {
  try { $t = Get-CimInstance -Namespace root\cimv2\security\microsofttpm Win32_Tpm -ErrorAction Stop; $tpm = [pscustomobject]@{ present = $true; enabled = $t.IsEnabled_InitialValue; activated = $t.IsActivated_InitialValue; version = $t.SpecVersion } } catch {} }
$dg = $null; try { $g = Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard Win32_DeviceGuard -ErrorAction Stop; $dg = [pscustomobject]@{ vbs = [int]$g.VirtualizationBasedSecurityStatus; running = @($g.SecurityServicesRunning); configured = @($g.SecurityServicesConfigured) } } catch {}
$fw = @(Get-NetFirewallProfile | ForEach-Object { [pscustomobject]@{ name = $_.Name; enabled = [bool]$_.Enabled; inbound = [string]$_.DefaultInboundAction } })
$smb1 = $null; try { $smb1 = (Get-SmbServerConfiguration -ErrorAction Stop).EnableSMB1Protocol } catch {}
$lastUpd = $null; try { $lastUpd = D ((New-Object -ComObject Microsoft.Update.AutoUpdate).Results.LastInstallationSuccessDate) } catch {}
J ([pscustomobject]@{
  defender = $def; threats = $threats; antivirus = $av; uac = $uac; bitlocker = $bl; tpm = $tpm; deviceGuard = $dg; firewall = $fw
  secureBoot = (RegV 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State' 'UEFISecureBootEnabled'); lsaPpl = RegV 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'RunAsPPL'
  smartScreen = RegV 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer' 'SmartScreenEnabled'; smb1 = $smb1
  rdp = (RegV 'HKLM:\System\CurrentControlSet\Control\Terminal Server' 'fDenyTSConnections') -eq 0; lastUpdate = $lastUpd
  autorun = RegV 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'NoDriveTypeAutoRun'
  elevated = (New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
})
"#;

// ───────────────────────────── Registry (read) ─────────────────────────────
const REGISTRY: &str = r#"
$map = @{ 'HKLM' = 'HKEY_LOCAL_MACHINE'; 'HKCU' = 'HKEY_CURRENT_USER'; 'HKCR' = 'HKEY_CLASSES_ROOT'; 'HKU' = 'HKEY_USERS'; 'HKCC' = 'HKEY_CURRENT_CONFIG' }
$parts = $env:PB_PATH -split '\\', 2; $full = 'Registry::' + $map[$parts[0]]; if ($parts.Count -gt 1 -and $parts[1]) { $full += '\' + $parts[1] }
$k = Get-Item -LiteralPath $full -ErrorAction Stop
$subs = @(Get-ChildItem -LiteralPath $full | ForEach-Object { $_.PSChildName } | Sort-Object)
$vals = @($k.GetValueNames() | Sort-Object | ForEach-Object { $n = $_; $kind = [string]$k.GetValueKind($n); $v = $k.GetValue($n, $null, 'DoNotExpandEnvironmentNames')
  $txt = switch ($kind) { 'Binary' { $b = [byte[]]$v; (($b | Select-Object -First 64 | ForEach-Object { $_.ToString('X2') }) -join ' ') + $(if ($b.Length -gt 64) { " … ($($b.Length) bytes)" } else { '' }) }
    'MultiString' { (@($v) -join "`n") } 'DWord' { '0x{0:X8} ({1})' -f ([uint32]([int64]$v -band 0xFFFFFFFF)), ([uint32]([int64]$v -band 0xFFFFFFFF)) } 'QWord' { '0x{0:X16} ({0})' -f [int64]$v } default { "$v" } }
  [pscustomobject]@{ name = $n; kind = $kind; data = $txt } })
J ([pscustomobject]@{ path = $env:PB_PATH; subkeys = $subs; values = $vals; count = $subs.Count })
"#;

// ───────────────────────────── Power ─────────────────────────────
const POWER: &str = r#"
$plans = @((& powercfg.exe /list) | ForEach-Object { if ($_ -match '([0-9a-fA-F-]{36})\s+\((.+?)\)\s*(\*)?') { [pscustomobject]@{ guid = $Matches[1]; name = $Matches[2]; active = [bool]$Matches[3] } } })
function Q($sub, $set) { $o = (& powercfg.exe /query SCHEME_CURRENT $sub $set) -join "`n"; $h = [regex]::Matches($o, '0x([0-9a-fA-F]{8})') | ForEach-Object { [Convert]::ToInt64($_.Groups[1].Value, 16) }
  if ($h.Count -ge 2) { [pscustomobject]@{ ac = $h[-2]; dc = $h[-1] } } else { $null } }
$settings = [pscustomobject]@{ monitor = Q 'SUB_VIDEO' 'VIDEOIDLE'; sleep = Q 'SUB_SLEEP' 'STANDBYIDLE'; hibernate = Q 'SUB_SLEEP' 'HIBERNATEIDLE'; disk = Q 'SUB_DISK' 'DISKIDLE'
  lid = Q 'SUB_BUTTONS' 'LIDACTION'; button = Q 'SUB_BUTTONS' 'PBUTTONACTION'; cpuMin = Q 'SUB_PROCESSOR' 'PROCTHROTTLEMIN'; cpuMax = Q 'SUB_PROCESSOR' 'PROCTHROTTLEMAX' }
$bat = @(Get-CimInstance Win32_Battery | ForEach-Object { [pscustomobject]@{ name = $_.Name; charge = $_.EstimatedChargeRemaining; status = [int]$_.BatteryStatus; runtime = $_.EstimatedRunTime; chemistry = [int]$_.Chemistry } })
$design = $null; $full = $null
try { $design = (Get-CimInstance -Namespace root\wmi BatteryStaticData -ErrorAction Stop | Select-Object -First 1).DesignedCapacity; $full = (Get-CimInstance -Namespace root\wmi BatteryFullChargedCapacity -ErrorAction Stop | Select-Object -First 1).FullChargedCapacity } catch {}
$states = ((& powercfg.exe /a) -join "`n")
$req = ((& powercfg.exe /requests 2>$null) -join "`n")
$onAC = $null; try { $onAC = [bool](Get-CimInstance -Namespace root\wmi BatteryStatus -ErrorAction Stop | Select-Object -First 1).PowerOnline } catch {}
J ([pscustomobject]@{ plans = $plans; settings = $settings; batteries = $bat; designCapacity = $design; fullCapacity = $full; sleepStates = $states; requests = $req
  hibernate = (RegV 'HKLM:\SYSTEM\CurrentControlSet\Control\Power' 'HibernateEnabled') -eq 1
  fastStartup = (RegV 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Power' 'HiberbootEnabled') -eq 1
  onAC = $onAC })
"#;

// ───────────────────────────── Remote ─────────────────────────────
const REMOTE_PROBE: &str = r#"
$h = $env:PB_HOST
function Port($p) { $c = New-Object Net.Sockets.TcpClient; try { $a = $c.BeginConnect($h, $p, $null, $null); $ok = $a.AsyncWaitHandle.WaitOne(1500); if ($ok) { $c.EndConnect($a) }; return $ok -and $c.Connected } catch { return $false } finally { $c.Close() } }
$ping = $false; try { $ping = Test-Connection -ComputerName $h -Count 1 -Quiet -ErrorAction Stop } catch {}
$ip = $null; try { $ip = ([Net.Dns]::GetHostAddresses($h) | Select-Object -First 1).IPAddressToString } catch {}
$wsman = $false; try { $null = Test-WSMan -ComputerName $h -ErrorAction Stop; $wsman = $true } catch {}
J ([pscustomobject]@{ host = $h; ip = $ip; ping = $ping; winrm = $wsman; rdp = (Port 3389); smb = (Port 445); rpc = (Port 135); checked = D (Get-Date) })
"#;

const REMOTE_INVENTORY: &str = r#"
$s = New-CimSession -ComputerName $env:PB_HOST -OperationTimeoutSec 30 -ErrorAction Stop
try {
  $os = Get-CimInstance -CimSession $s Win32_OperatingSystem; $cs = Get-CimInstance -CimSession $s Win32_ComputerSystem
  $disks = @(Get-CimInstance -CimSession $s Win32_LogicalDisk -Filter 'DriveType=3' | ForEach-Object { [pscustomobject]@{ drive = $_.DeviceID; size = [uint64]$_.Size; free = [uint64]$_.FreeSpace } })
  $stopped = @(Get-CimInstance -CimSession $s Win32_Service -Filter "StartMode='Auto' AND State<>'Running'" | ForEach-Object Name)
  J ([pscustomobject]@{ hostname = $cs.Name; os = $os.Caption; build = $os.BuildNumber; lastBoot = D $os.LastBootUpTime; model = "$($cs.Manufacturer) $($cs.Model)"
    memory = [uint64]$cs.TotalPhysicalMemory; freeMemory = [uint64]$os.FreePhysicalMemory * 1024; domain = $cs.Domain; user = $cs.UserName; disks = $disks; stoppedAutoServices = $stopped })
} finally { Remove-CimSession $s }
"#;

/// Runs every read-only provider against the real system. Only meaningful on
/// Windows (CI: windows-latest) — validates each embedded PowerShell script
/// end to end and that its output is well-formed JSON of the expected shape.
#[cfg(all(test, windows))]
mod windows_smoke {
    use super::*;
    fn q(m: &str, a: &[(&str, &str)]) -> Value {
        let args: HashMap<String, String> = a.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        match query(m, &args) {
            Ok(v) => v,
            Err(e) => panic!("provider {m} failed: {e}"),
        }
    }
    #[test]
    fn all_read_only_providers_return_json() {
        assert!(q("overview", &[])["hostname"].is_string());
        assert!(q("health", &[]).is_array());
        assert!(q("devices", &[]).as_array().map(|a| !a.is_empty()).unwrap_or(false));
        assert!(q("drivers", &[]).is_array());
        assert!(q("disks", &[])["volumes"].is_array());
        assert!(q("services", &[]).as_array().map(|a| a.len() > 20).unwrap_or(false));
        assert!(q("service_details", &[("name", "EventLog")])["dependents"].is_array());
        assert!(q("users", &[])["groups"].is_array());
        assert!(q("event_logs", &[]).is_array());
        assert!(q("events", &[("log", "System"), ("level", "0"), ("hours", "720"), ("max", "50")]).is_array());
        assert!(q("event_summary", &[])["hours"].is_array());
        assert!(q("tasks", &[]).is_array());
        assert!(q("config", &[])["environment"].is_array());
        assert!(q("network", &[])["adapters"].is_array());
        assert!(q("firewall_rules", &[]).is_array());
        assert!(q("software", &[])["apps"].is_array());
        assert!(q("security", &[])["uac"].is_object());
        assert!(q("registry", &[("path", "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion")])["values"].is_array());
        assert!(q("power", &[])["plans"].is_array());
        assert!(q("remote_probe", &[("host", "localhost")])["host"].is_string());
    }
}
