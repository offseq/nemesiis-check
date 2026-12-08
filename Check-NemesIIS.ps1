<#
  Host-side NemesIIS (CVE-2026-142748) check. Read-only; run elevated on the IIS host; Windows PowerShell 4.0+ or PowerShell 7.
  Fixed builds per MSRC affectedProduct API / CVRF (2026-12-08 release). Prints one JSON object; list fields are always arrays.
  Verdict (exit code):
    PATCHED (0)                  every System.Web.dll at or above its fixed build, no older copy loaded in a w3wp
    NOT_AFFECTED_PLATFORM (0)    no IIS, or IIS without ASP.NET (no InetStp component and no handler mapping)
    VULNERABLE_UNPATCHED (1)     a System.Web.dll below its fixed build
    NO_FIX_AVAILABLE_REVIEW (2)  no MSRC fix for this OS build / .NET line (2012 R2, out-of-support or unknown builds)
    UNKNOWN (3)                  required data unreadable (not elevated, no System.Web.dll, w3wp modules unreadable)
    PATCHED_PENDING_RESTART (4)  patched on disk; reboot pending or a w3wp still has an older System.Web loaded
  Unreadable data: SitesError set, AspNetHandlers/AspNetInUse null, W3SVC or LoadedSystemWeb.Version UNREADABLE, InstalledFixKBs QUERY_FAILED.
  Fleet (remote exit code is lost; unreachable hosts produce no row):
    Invoke-Command -ComputerName (Get-Content hosts.txt) -FilePath .\Check-NemesIIS.ps1 | ConvertFrom-Json |
        Select-Object Host, Verdict, OS, InstalledFixKBs | Export-Csv nemesiis.csv -NoTypeInformation
#>
# 32-bit hosts (e.g. RMM agents) see redirected HKLM\SOFTWARE keys: rerun as 64-bit.
if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess -and $PSCommandPath) {
    & "$env:WINDIR\sysnative\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File $PSCommandPath
    exit $LASTEXITCODE
}
function Get-FixedBuild([version]$v, [int]$osBuild) {
    # MSRC rows per OS build: .NET 3.5 (CLR2), 4.6.2-4.7.2, 4.8, 4.8.1. No row means no fix (2012 R2, out-of-support or unknown builds).
    $row = switch ($osBuild) {
        14393 { '2.0.50727.8990', '4.7.4152.0', '4.8.4813.0', '' }
        17763 { '2.0.50727.9077', '4.7.4152.0', '4.8.4813.0', '' }
        { $_ -in 19044, 19045, 20348 } { '2.0.50727.9192', '', '4.8.4813.0', '4.8.9366.0' }
        { $_ -in 22631, 26100, 26200, 28000 } { '2.0.50727.9192', '', '', '4.8.9366.0' }
        26300 { '2.0.50727.9192', '', '', '4.8.10011.0' }
    }
    # 4.8 file builds: 4.8 below 9000, 4.8.1 from 9000; 10000+ is the 26H2 servicing line of 4.8.1.
    $i = if ($v.Major -eq 2) { 0 } elseif ($v.Major -eq 4 -and $v.Minor -in 6, 7) { 1 } elseif ($v.Major -eq 4 -and $v.Minor -eq 8) {
        if ($v.Build -lt 9000) { 2 } elseif ($v.Build -lt 10000 -or $osBuild -eq 26300) { 3 } }
    if ($row -and $null -ne $i -and $row[$i]) { $row[$i] } else { $null }
}
function Get-FileVersion($vi) { [version]"$($vi.FileMajorPart).$($vi.FileMinorPart).$($vi.FileBuildPart).$($vi.FilePrivatePart)" }

$nt     = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue
$build  = [int]$nt.CurrentBuildNumber
# Caption only: Win32_OperatingSystem is denied to non-admin network logons.
$os     = Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue
$fixKbs = 'KB5134786', 'KB5137282', 'KB5137284', 'KB5137285', 'KB5137286', 'KB5137287', 'KB5137288',
          'KB5137289', 'KB5137290', 'KB5137295', 'KB5137297', 'KB5137299', 'KB5138063'

$dlls = foreach ($f in Get-ChildItem "$env:WINDIR\Microsoft.NET\Framework*\v*\System.Web.dll",
        "$env:WINDIR\Microsoft.NET\assembly\GAC_*\System.Web\*\System.Web.dll",
        "$env:WINDIR\assembly\GAC_*\System.Web\*\System.Web.dll" -ErrorAction SilentlyContinue) {
    $v   = Get-FileVersion $f.VersionInfo
    $min = Get-FixedBuild $v $build
    [pscustomobject]@{ Path = $f.FullName; Version = "$v"; FixedIn = $min
        Status = if (-not $min) { 'NO_MSRC_FIX' } elseif ($v -ge [version]$min) { 'PATCHED' } else { 'VULNERABLE' } }
}

# Service key, not Get-Service: the SCM hides services from non-admin network logons.
$w3svc = Test-Path 'HKLM:\SYSTEM\CurrentControlSet\Services\W3SVC'
$svc   = Get-Service W3SVC -ErrorAction SilentlyContinue
$iis   = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\InetStp' -ErrorAction SilentlyContinue
$comp  = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\InetStp\Components' -ErrorAction SilentlyContinue
# Registry instead of Get-WindowsFeature: same on client and server SKUs, no module needed.
$aspnet = @('ASPNET45', 'ASPNET', 'NetFxExtensibility45', 'NetFxExtensibility' | Where-Object { $comp.$_ -eq 1 })

$sites = @(); $sitesError = $null; $handlers = $null
if ($w3svc) {
    try {
        Add-Type -Path "$env:WINDIR\System32\inetsrv\Microsoft.Web.Administration.dll"
        $sm = New-Object Microsoft.Web.Administration.ServerManager
        # Throws if applicationHost.config is unreadable; ServerManager.Sites would just be empty.
        $hs = $sm.GetApplicationHostConfiguration().GetSection('system.webServer/handlers').GetCollection()
        # Catches aspnet_regiis registrations that leave no InetStp\Components entry.
        $handlers = @($hs | Where-Object { $_['type'] -like 'System.Web.UI.PageHandlerFactory*' -or $_['scriptProcessor'] -like '*aspnet_isapi.dll' }).Count
        $sites = @(foreach ($s in $sm.Sites) {
            $apps = @(foreach ($a in $s.Applications) {
                $pool = $sm.ApplicationPools[$a.ApplicationPoolName]
                $clr  = if ($pool) { $pool.ManagedRuntimeVersion } else { 'MISSING_POOL' }
                $bits = if ($pool.Enable32BitAppOnWin64 -or -not [Environment]::Is64BitOperatingSystem) { 32 } else { 64 }
                $gac  = if ($clr -eq 'v2.0') { "$env:WINDIR\assembly\GAC_$bits\" } else { "$env:WINDIR\Microsoft.NET\assembly\GAC_$bits\" }
                $sw   = ($dlls | Where-Object { $_.Path.StartsWith($gac, 'OrdinalIgnoreCase') }).Status -join ','
                $path = [Environment]::ExpandEnvironmentVariables("$($a.VirtualDirectories['/'].PhysicalPath)")
                $tf   = try { $sm.GetWebConfiguration($s.Name, $a.Path).GetSection('system.web/httpRuntime')['targetFramework'] } catch { 'CONFIG_ERROR' }
                $pre  = try { ([xml](Get-Content -LiteralPath (Join-Path $path 'PrecompiledApp.config') -Raw -ErrorAction Stop)).precompiledApp.updatable } catch { $null }
                [pscustomobject]@{ Path = $a.Path; PhysicalPath = $path; AppPool = $a.ApplicationPoolName
                    Clr = $clr; Bitness = $bits; Pipeline = "$($pool.ManagedPipelineMode)"
                    SystemWebStatus = if ($clr -notmatch '^v[24]') { $null } elseif ($sw) { $sw } else { 'DLL_NOT_FOUND' }
                    # Akamai: targetFramework >= 4.6.2 disables the legacy path handling (defence in depth, not a fix)
                    HttpRuntimeTargetFramework = $tf; PrecompiledUpdatable = $pre }
            })
            $state = try { "$($s.State)" } catch { 'Unknown' }
            [pscustomobject]@{ Name = $s.Name; State = $state; Applications = $apps
                Bindings = ($s.Bindings | ForEach-Object { "$($_.Protocol)/$($_.BindingInformation)" }) -join ';' }
        })
    } catch { $sitesError = $_.Exception.Message }
}

$reboot = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
          (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
$kbs = try { @(Get-HotFix -ErrorAction Stop | Where-Object HotFixID -in $fixKbs | ForEach-Object HotFixID) } catch { @('QUERY_FAILED') }
# Old System.Web stays mapped in running workers until recycle.
$loaded = @(Get-Process w3wp -ErrorAction SilentlyContinue | ForEach-Object {
    $p = $_
    try {
        $files = @($p.Modules | ForEach-Object FileName)
        # Windows PowerShell lists only modules of its own bitness: ask one matching the worker.
        if ([Environment]::Is64BitOperatingSystem -and ($p.Path -like '*\SysWOW64\*') -eq [Environment]::Is64BitProcess -and -not ($files -match '\\System\.Web(\.ni)?\.dll$')) {
            $files = @(& "$env:WINDIR\$(if ([Environment]::Is64BitProcess) { 'SysWOW64' } else { 'sysnative' })\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -Command "(Get-Process -Id $($p.Id) -ErrorAction Stop).Modules.FileName")
        }
        # Without access the module list is empty rather than an error.
        if (-not $files) { throw }
        $files -match '\\System\.Web(\.ni)?\.dll$' | ForEach-Object { [pscustomobject]@{ Pid = $p.Id; Path = $_; Version = "$(Get-FileVersion (Get-Item -LiteralPath $_).VersionInfo)" } }
    } catch { [pscustomobject]@{ Pid = $p.Id; Path = $null; Version = 'UNREADABLE' } }
})
$stale = @($loaded | Where-Object { $_.Version -ne 'UNREADABLE' -and [version]$_.Version -lt ((Get-FixedBuild ([version]$_.Version) $build) -as [version]) }).Count -gt 0
$inUse = if ($sitesError) { $null } else { @($sites | Where-Object State -eq 'Started' | ForEach-Object Applications | Where-Object Clr -match '^v[24]').Count -gt 0 }

$verdict = if (-not $w3svc) { 'NOT_AFFECTED_PLATFORM' }
    elseif (-not $build) { 'UNKNOWN' }
    elseif (-not $aspnet -and -not $handlers) { if ($comp -and $null -ne $handlers) { 'NOT_AFFECTED_PLATFORM' } else { 'UNKNOWN' } }
    elseif (-not $dlls) { 'UNKNOWN' }
    elseif ($dlls.Status -contains 'VULNERABLE') { 'VULNERABLE_UNPATCHED' }
    elseif ($dlls.Status -contains 'NO_MSRC_FIX') { 'NO_FIX_AVAILABLE_REVIEW' }
    elseif ($reboot -or $stale) { 'PATCHED_PENDING_RESTART' }
    elseif ($loaded.Version -contains 'UNREADABLE') { 'UNKNOWN' }
    else { 'PATCHED' }

[pscustomobject]@{
    TimestampUtc     = (Get-Date).ToUniversalTime().ToString('o')
    Host             = $env:COMPUTERNAME
    OS               = "$(if ($os) { $os.Caption } else { $nt.ProductName }) build $build.$($nt.UBR)"
    PSVersion        = "$($PSVersionTable.PSVersion)"
    Elevated         = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    IISVersion       = if ($iis) { "$($iis.MajorVersion).$($iis.MinorVersion)" } else { $null }
    W3SVC            = if (-not $w3svc) { $null } elseif ($svc) { "$($svc.Status)" } else { 'UNREADABLE' }
    AspNetComponents = $aspnet -join ','
    AspNetHandlers   = $handlers
    AspNetInUse      = $inUse
    LoadedSystemWeb  = $loaded
    SystemWeb        = @($dlls)
    RebootPending    = $reboot
    InstalledFixKBs  = $kbs -join ','
    Sites            = $sites
    SitesError       = $sitesError
    Verdict          = $verdict
} | ConvertTo-Json -Depth 5
exit [int]@{ VULNERABLE_UNPATCHED = 1; NO_FIX_AVAILABLE_REVIEW = 2; UNKNOWN = 3; PATCHED_PENDING_RESTART = 4 }[$verdict]
