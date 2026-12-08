#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0' }
# Static checks run anywhere; verdict tests run the whole script against mocked host state (Windows only).

BeforeDiscovery {
    $script:OnWindows = $env:OS -eq 'Windows_NT'
    $script:HasPssa = [bool](Get-Module -ListAvailable PSScriptAnalyzer)
}

BeforeAll {
    $script:Path = (Resolve-Path (Join-Path $PSScriptRoot '../../Check-NemesIIS.ps1')).Path
    $script:Text = [IO.File]::ReadAllText($Path)
    $pe = $null
    $script:Ast  = [Management.Automation.Language.Parser]::ParseFile($Path, [ref]$null, [ref]$pe)
    $script:ParseErrors = $pe
    $script:Verdicts = 'PATCHED', 'NOT_AFFECTED_PLATFORM', 'VULNERABLE_UNPATCHED', 'NO_FIX_AVAILABLE_REVIEW', 'UNKNOWN', 'PATCHED_PENDING_RESTART'
    $script:Gac64 = "$env:WINDIR\Microsoft.NET\assembly\GAC_64\System.Web\v4.0_4.0.0.0__b03f5f7f11d50a3a\System.Web.dll"
    $script:Ni64  = 'C:\Windows\assembly\NativeImages_v4.0.30319_64\System.Web\0\System.Web.ni.dll'

    function New-Vi([string]$v) { $x = [version]$v; [pscustomobject]@{ FileMajorPart = $x.Major; FileMinorPart = $x.Minor; FileBuildPart = $x.Build; FilePrivatePart = $x.Revision } }
    function New-Handlers([int]$n) { @(1..$n | Where-Object { $n } | ForEach-Object { @{ type = 'System.Web.UI.PageHandlerFactory'; scriptProcessor = '' } }) }

    # Fake Microsoft.Web.Administration.ServerManager: one site, one app, DefaultAppPool.
    function New-FakeServerManager([int]$handlers, [bool]$denied) {
        $col = New-Handlers $handlers
        $sec = [pscustomobject]@{ Col = $col } | Add-Member -PassThru ScriptMethod GetCollection { , $this.Col }
        $ahc = [pscustomobject]@{ Sec = $sec; Denied = $denied } | Add-Member -PassThru ScriptMethod GetSection {
            if ($this.Denied) { throw 'Filename: redirection.config Error: Cannot read configuration file due to insufficient permissions' }; $this.Sec }
        $wc  = [pscustomobject]@{} | Add-Member -PassThru ScriptMethod GetSection { @{ targetFramework = '4.8' } }
        $app = [pscustomobject]@{ Path = '/'; ApplicationPoolName = 'DefaultAppPool'; VirtualDirectories = @{ '/' = [pscustomobject]@{ PhysicalPath = '%SystemDrive%\app_missing' } } }
        $site = [pscustomobject]@{ Name = 'Default Web Site'; State = 'Started'; Applications = @($app); Bindings = @([pscustomobject]@{ Protocol = 'http'; BindingInformation = '*:80:' }) }
        [pscustomobject]@{
            Sites            = @($site)
            ApplicationPools = @{ DefaultAppPool = [pscustomobject]@{ ManagedRuntimeVersion = 'v4.0'; Enable32BitAppOnWin64 = $false; ManagedPipelineMode = 'Integrated' } }
            Ahc = $ahc; Wc = $wc
        } | Add-Member -PassThru ScriptMethod GetApplicationHostConfiguration { $this.Ahc } |
            Add-Member -PassThru ScriptMethod GetWebConfiguration { param($s, $p) $this.Wc }
    }

    # Runs the script against mocked state. Defaults: Server 2025, unpatched, elevated, ASP.NET 4.x registered, one 64-bit worker.
    function Invoke-Check([hashtable]$o) {
        $c = @{ Build = '26100'; Dll = '4.8.9266.0'; Loaded = $null; ModulesDenied = $false; Iis = $true; Svc = $true; Cim = $true
                Comp = @{ W3SVC = 1; ASPNET45 = 1; NetFxExtensibility45 = 1 }; Handlers = 25; ConfigDenied = $false
                NoDll = $false; Reboot = $false; HotFix = @(); HotFixDenied = $false }
        foreach ($k in $o.Keys) { $c[$k] = $o[$k] }
        if (-not $c.Loaded) { $c.Loaded = $c.Dll }

        Mock Get-ItemProperty { [pscustomobject]@{ CurrentBuildNumber = $c.Build; UBR = 1; ProductName = 'Mock Registry ProductName' } } -ParameterFilter { "$Path" -like '*\Windows NT\CurrentVersion' }
        Mock Get-ItemProperty { [pscustomobject]@{ MajorVersion = 10; MinorVersion = 0 } } -ParameterFilter { "$Path" -like '*\InetStp' }
        Mock Get-ItemProperty { if ($c.Comp) { [pscustomobject]$c.Comp } } -ParameterFilter { "$Path" -like '*\InetStp\Components' }
        Mock Get-CimInstance { if ($c.Cim) { [pscustomobject]@{ Caption = 'Mock CIM Caption' } } }
        Mock Get-ChildItem { if (-not $c.NoDll) { [pscustomobject]@{ FullName = $Gac64; VersionInfo = New-Vi $c.Dll } } }
        Mock Test-Path { $c.Iis } -ParameterFilter { "$Path" -like '*\Services\W3SVC' }
        Mock Test-Path { $c.Reboot } -ParameterFilter { "$Path" -like '*RebootPending' -or "$Path" -like '*RebootRequired' }
        Mock Get-Service { if ($c.Svc) { [pscustomobject]@{ Status = 'Running' } } }
        Mock Add-Type { }
        Mock New-Object { New-FakeServerManager $c.Handlers $c.ConfigDenied } -ParameterFilter { $TypeName -eq 'Microsoft.Web.Administration.ServerManager' }
        Mock Get-HotFix { if ($c.HotFixDenied) { throw 'Access denied' }; $c.HotFix | ForEach-Object { [pscustomobject]@{ HotFixID = $_ } } }
        Mock Get-Process { if ($c.Iis) { [pscustomobject]@{ Id = 4242; Path = 'C:\Windows\system32\inetsrv\w3wp.exe'
                    Modules = if ($c.ModulesDenied) { @() } else { @([pscustomobject]@{ FileName = 'C:\Windows\system32\inetsrv\w3wp.exe' }, [pscustomobject]@{ FileName = $Ni64 }) } } } }
        Mock Get-Item { [pscustomobject]@{ VersionInfo = New-Vi $c.Loaded } } -ParameterFilter { $LiteralPath -eq $Ni64 }

        $out  = & $Path
        $code = $LASTEXITCODE
        $json = $out -join "`n"
        @{ Exit = $code; Text = $json; J = $json | ConvertFrom-Json }
    }
}

Describe 'Static' {
    It 'parses without errors' { $ParseErrors | Should -BeNullOrEmpty }
    It 'is ASCII only (no em/en dashes or smart quotes)' { $Text -cmatch '[^\x00-\x7F]' | Should -BeFalse }
    It 'avoids PS 5+ only [type]::new and classes' {
        $Text | Should -Not -Match '::new\('
        $Ast.FindAll({ param($n) $n -is [Management.Automation.Language.TypeDefinitionAst] }, $true) | Should -BeNullOrEmpty
    }
    It 'documents verdict <_> with its exit code in the header' -ForEach 'PATCHED', 'NOT_AFFECTED_PLATFORM', 'VULNERABLE_UNPATCHED', 'NO_FIX_AVAILABLE_REVIEW', 'UNKNOWN', 'PATCHED_PENDING_RESTART' {
        $Text.Substring(0, $Text.IndexOf('#>')) | Should -Match ([regex]::Escape($_) + ' \(\d\)')
    }
    It 'emits only documented verdicts and maps exit codes as documented' {
        $used = [regex]::Matches($Ast.Find({ param($n) $n -is [Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -eq '$verdict' }, $true).Right.Extent.Text, "\{ '([A-Z_]+)' \}") | ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique
        $used | Should -Be ($Verdicts | Sort-Object)
        foreach ($m in [regex]::Matches($Text, '(?m)^\s+([A-Z_]+) \((\d)\)')) {
            $exitMap = $Ast.Find({ param($n) $n -is [Management.Automation.Language.HashtableAst] -and $n.Extent.Text -match 'VULNERABLE_UNPATCHED = 1' }, $true).SafeGetValue()
            [int]$exitMap[$m.Groups[1].Value] | Should -Be ([int]$m.Groups[2].Value) -Because $m.Groups[1].Value
        }
    }
    It 'passes PSUseCompatibleSyntax for 4.0, 5.1 and 7.0' -Skip:(-not $HasPssa) {
        Invoke-ScriptAnalyzer -Path $Path -IncludeRule PSUseCompatibleSyntax -Settings @{ Rules = @{ PSUseCompatibleSyntax = @{ Enable = $true; TargetVersions = '4.0', '5.1', '7.0' } } } |
            Should -BeNullOrEmpty
    }
}

Describe 'Verdicts on mocked hosts' -Skip:(-not $OnWindows) {
    It '<Name> -> <Verdict> (exit <Exit>)' -ForEach @(
        @{ Name = 'IIS absent';                                   Exit = 0; Verdict = 'NOT_AFFECTED_PLATFORM';   Mock = @{ Iis = $false; Svc = $false } }
        @{ Name = 'IIS without ASP.NET (component and handlers)'; Exit = 0; Verdict = 'NOT_AFFECTED_PLATFORM';   Mock = @{ Comp = @{ W3SVC = 1; StaticContent = 1 }; Handlers = 0 } }
        @{ Name = 'unpatched Server 2025';                        Exit = 1; Verdict = 'VULNERABLE_UNPATCHED';    Mock = @{} }
        @{ Name = 'ASP.NET only via handler mapping';             Exit = 1; Verdict = 'VULNERABLE_UNPATCHED';    Mock = @{ Comp = @{ W3SVC = 1 } } }
        @{ Name = '2012 R2';                                      Exit = 2; Verdict = 'NO_FIX_AVAILABLE_REVIEW'; Mock = @{ Build = '9600'; Dll = '4.8.4811.0' } }
        @{ Name = 'no System.Web.dll found';                      Exit = 3; Verdict = 'UNKNOWN';                 Mock = @{ NoDll = $true } }
        @{ Name = 'OS build unreadable';                          Exit = 3; Verdict = 'UNKNOWN';                 Mock = @{ Build = $null } }
        @{ Name = 'no ASP.NET component, config unreadable';      Exit = 3; Verdict = 'UNKNOWN';                 Mock = @{ Comp = @{ W3SVC = 1 }; ConfigDenied = $true } }
        @{ Name = 'components unreadable, handlers 0';            Exit = 3; Verdict = 'UNKNOWN';                 Mock = @{ Comp = $null; Handlers = 0 } }
        @{ Name = 'patched, worker modules unreadable';           Exit = 3; Verdict = 'UNKNOWN';                 Mock = @{ Dll = '4.8.9366.0'; ModulesDenied = $true } }
        @{ Name = 'patched, reboot pending';                      Exit = 4; Verdict = 'PATCHED_PENDING_RESTART'; Mock = @{ Dll = '4.8.9366.0'; Reboot = $true } }
        @{ Name = 'patched, worker has old System.Web loaded';    Exit = 4; Verdict = 'PATCHED_PENDING_RESTART'; Mock = @{ Dll = '4.8.9366.0'; Loaded = '4.8.9266.0' } }
        @{ Name = 'patched, workers recycled';                    Exit = 0; Verdict = 'PATCHED';                 Mock = @{ Dll = '4.8.9366.0'; HotFix = 'KB5137282' } }
        @{ Name = '26H2 on 4.8.10011';                            Exit = 0; Verdict = 'PATCHED';                 Mock = @{ Build = '26300'; Dll = '4.8.10011.0' } }
        @{ Name = '26H2 on 4.8.9366 (fixed elsewhere only)';      Exit = 1; Verdict = 'VULNERABLE_UNPATCHED';    Mock = @{ Build = '26300'; Dll = '4.8.9366.0' } }
    ) {
        $r = Invoke-Check $Mock
        $r.J.Verdict | Should -Be $Verdict
        $r.Exit | Should -Be $Exit
        $r.Text | Should -Not -Match ':\s*\{\s*\}'
    }

    It 'non-admin network logon: no false PATCHED/NOT_AFFECTED, unreadable data flagged' {
        $r = Invoke-Check @{ Svc = $false; Cim = $false; ConfigDenied = $true; HotFixDenied = $true; ModulesDenied = $true }
        $r.J.Verdict | Should -Be 'VULNERABLE_UNPATCHED'
        $r.J.W3SVC | Should -Be 'UNREADABLE'
        $r.J.SitesError | Should -Match 'insufficient permissions'
        $r.J.AspNetHandlers | Should -BeNullOrEmpty
        $r.J.AspNetInUse | Should -BeNullOrEmpty
        $r.J.InstalledFixKBs | Should -Be 'QUERY_FAILED'
        $r.J.LoadedSystemWeb[0].Version | Should -Be 'UNREADABLE'
        $r.J.OS | Should -BeLike 'Mock Registry ProductName build 26100.1'
        Should -Invoke Add-Type -Times 1 -Exactly
    }

    It 'JSON contract: list fields are arrays, no {} or PS type noise, FixedIn null when no fix' {
        $r = Invoke-Check @{ Build = '9600'; Dll = '4.8.4811.0' }
        foreach ($k in 'Sites', 'SystemWeb', 'LoadedSystemWeb') { , $r.J.$k | Should -BeOfType [array] -Because $k }
        , $r.J.Sites[0].Applications | Should -BeOfType [array]
        $r.Text | Should -Not -Match ':\s*\{\s*\}'
        $r.Text | Should -Not -Match '@\{|System\.(Collections|Object)|"value":|"Count":'
        $r.Text | Should -Match '"FixedIn":\s*null'
        $r.J.Sites[0].Applications[0].HttpRuntimeTargetFramework | Should -Be '4.8'
        $r.J.Sites[0].Applications[0].SystemWebStatus | Should -Be 'NO_MSRC_FIX'
        $r.J.PSObject.Properties.Name | Should -Be 'TimestampUtc', 'Host', 'OS', 'PSVersion', 'Elevated', 'IISVersion', 'W3SVC', 'AspNetComponents', 'AspNetHandlers',
            'AspNetInUse', 'LoadedSystemWeb', 'SystemWeb', 'RebootPending', 'InstalledFixKBs', 'Sites', 'SitesError', 'Verdict'
    }
}
