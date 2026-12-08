#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0' }
# Get-FixedBuild against every MSRC affectedProduct row for CVE-2026-142748 (API and CVRF, 2026-12-08: 21 rows).

BeforeDiscovery {
    $script:Msrc = @'
Platform,OsBuild,Product,KB,Fixed
Windows 10 version 1607,14393,3.5 AND 4.6.2/4.7/4.7.1/4.7.2,KB5134786,2.0.50727.8990 4.7.4152.0
Windows 10 version 1607,14393,4.8,KB5137295,4.8.4813.0
Windows Server 2016,14393,3.5 AND 4.6.2/4.7/4.7.1/4.7.2,KB5134786,2.0.50727.8990 4.7.4152.0
Windows Server 2016,14393,4.8,KB5137295,4.8.4813.0
Windows 10 version 1809,17763,3.5 AND 4.7.2,KB5137290,2.0.50727.9077 4.7.4152.0
Windows 10 version 1809,17763,3.5 AND 4.8,KB5137289,2.0.50727.9077 4.8.4813.0
Windows Server 2019,17763,3.5 AND 4.6.2/4.7/4.7.1/4.7.2,KB5137290,2.0.50727.9077 4.7.4152.0
Windows Server 2019,17763,3.5 AND 4.8,KB5137289,2.0.50727.9077 4.8.4813.0
Windows 10 version 21H2,19044,3.5 AND 4.8,KB5137288,2.0.50727.9192 4.8.4813.0
Windows 10 version 21H2,19044,3.5 AND 4.8.1,KB5137285,2.0.50727.9192 4.8.9366.0
Windows 10 version 22H2,19045,3.5 AND 4.8,KB5137288,2.0.50727.9192 4.8.4813.0
Windows 10 version 22H2,19045,3.5 AND 4.8.1,KB5137285,2.0.50727.9192 4.8.9366.0
Windows Server 2022,20348,3.5 AND 4.8,KB5137287,2.0.50727.9192 4.8.4813.0
Windows Server 2022,20348,3.5 AND 4.8.1,KB5137284,2.0.50727.9192 4.8.9366.0
Windows 11 version 23H2,22631,3.5 AND 4.8.1,KB5137286,2.0.50727.9192 4.8.9366.0
Windows 11 version 24H2,26100,3.5 AND 4.8.1,KB5137282,2.0.50727.9192 4.8.9366.0
Windows Server 2025,26100,3.5 AND 4.8.1,KB5137282,2.0.50727.9192 4.8.9366.0
Windows 11 version 25H2,26200,3.5 AND 4.8.1,KB5137282,2.0.50727.9192 4.8.9366.0
Windows 11 version 26H2,26300,3.5 AND 4.8.1,KB5137299,2.0.50727.9192 4.8.10011.0
Windows 11 version 26H1,28000,3.5,KB5138063,2.0.50727.9192
Windows 11 version 26H1,28000,4.8.1,KB5137297,4.8.9366.0
'@ | ConvertFrom-Csv

    function Get-Line([version]$v) {
        if ($v.Major -eq 2) { '3.5' } elseif ($v.Major -eq 4 -and $v.Minor -in 6, 7) { '4.7' }
        elseif ($v.Major -eq 4 -and $v.Minor -eq 8) { if ($v.Build -lt 9000) { '4.8' } else { '4.8.1' } }
    }
    function Get-ProductLines([string]$product) {
        foreach ($t in ($product -split ' AND ')) { switch -Regex ($t) { '^3\.5$' { '3.5' } '4\.7' { '4.7' } '^4\.8$' { '4.8' } '^4\.8\.1$' { '4.8.1' } } }
    }
    # Independent oracle: the fixed build of the MSRC row covering this OS build and .NET line, else $null.
    function Get-Expected([int]$osBuild, [version]$v) {
        $line = Get-Line $v
        if (-not $line) { return $null }
        foreach ($r in $Msrc | Where-Object { [int]$_.OsBuild -eq $osBuild }) {
            if ((Get-ProductLines $r.Product) -notcontains $line) { continue }
            $f = $r.Fixed -split ' ' | Where-Object { (Get-Line $_) -eq $line }
            # A 4.8.10xxx DLL outside 26H2 has no MSRC row: fail closed.
            if ($v.Build -ge 10000 -and ([version]$f).Build -lt 10000) { return $null }
            return $f
        }
        $null
    }

    $fixed  = $Msrc.Fixed -split ' ' | Sort-Object -Unique
    $sample = @(foreach ($f in $fixed) {
            $x = [version]$f
            $f; "$($x.Major).$($x.Minor).$($x.Build - 1).$($x.Revision)"; "$($x.Major).$($x.Minor).$($x.Build).$($x.Revision + 1)"; "$($x.Major).$($x.Minor).$($x.Build + 1).0"
        }) + '4.6.1590.0', '4.8.3761.0', '4.8.9032.0', '4.8.9266.0', '4.8.10000.0', '4.0.30319.42000', '1.1.4322.573', '2.0.50727.4927'
    $osBuilds = @($Msrc.OsBuild | Sort-Object -Unique) + 0, 9200, 9600, 10240, 17134, 18363, 22000, 22621, 26400
    $script:Matrix = foreach ($b in $osBuilds) { foreach ($s in $sample | Sort-Object -Unique) { @{ OsBuild = [int]$b; Dll = $s; Expected = Get-Expected $b $s } } }
    $script:RowCases = foreach ($r in $Msrc) { foreach ($f in $r.Fixed -split ' ') { @{ Platform = $r.Platform; Product = $r.Product; KB = $r.KB; OsBuild = [int]$r.OsBuild; Fixed = $f } } }
}

BeforeAll {
    $script:Path = Join-Path $PSScriptRoot '../../Check-NemesIIS.ps1'
    $ast = [Management.Automation.Language.Parser]::ParseFile($Path, [ref]$null, [ref]$null)
    $fn  = $ast.Find({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Get-FixedBuild' }, $true)
    . ([scriptblock]::Create($fn.Extent.Text))
    function Get-Status([version]$v, [int]$osBuild) {
        $min = Get-FixedBuild $v $osBuild
        if (-not $min) { 'NO_MSRC_FIX' } elseif ($v -ge [version]$min) { 'PATCHED' } else { 'VULNERABLE' }
    }
}

Describe 'Get-FixedBuild: every MSRC row' {
    It '<Platform> / .NET <Product> (<KB>): fixed <Fixed>' -ForEach $RowCases {
        $x = [version]$Fixed
        Get-FixedBuild $x $OsBuild | Should -Be $Fixed
        Get-Status $x $OsBuild | Should -Be 'PATCHED'
        Get-Status ([version]"$($x.Major).$($x.Minor).$($x.Build).$($x.Revision + 1)") $OsBuild | Should -Be 'PATCHED'
        Get-Status ([version]"$($x.Major).$($x.Minor).$($x.Build - 1).$($x.Revision)") $OsBuild | Should -Be 'VULNERABLE'
    }
}

Describe 'Get-FixedBuild: OS build x DLL version matrix' {
    It 'OS <OsBuild>, System.Web <Dll> -> <Expected>' -ForEach $Matrix {
        Get-FixedBuild ([version]$Dll) $OsBuild | Should -Be $Expected
    }
}

Describe 'Get-FixedBuild: named cases' {
    It '<Name>' -ForEach @(
        @{ Name = 'Server 2025 lab VM, unpatched';          OsBuild = 26100; Dll = '4.8.9266.0';      Status = 'VULNERABLE' }
        @{ Name = 'Server 2025 patched';                    OsBuild = 26100; Dll = '4.8.9366.0';      Status = 'PATCHED' }
        @{ Name = '26H2 below 4.8.10011';                   OsBuild = 26300; Dll = '4.8.10010.0';     Status = 'VULNERABLE' }
        @{ Name = '26H2 still on the 4.8.9xxx line';        OsBuild = 26300; Dll = '4.8.9400.0';      Status = 'VULNERABLE' }
        @{ Name = '26H1 (28000) 4.8.1 patched';             OsBuild = 28000; Dll = '4.8.9366.0';      Status = 'PATCHED' }
        @{ Name = '25H2 (26200) .NET 3.5 unpatched';        OsBuild = 26200; Dll = '2.0.50727.9191';  Status = 'VULNERABLE' }
        @{ Name = '2022 on 4.8 (not 4.8.1) patched';        OsBuild = 20348; Dll = '4.8.4813.0';      Status = 'PATCHED' }
        @{ Name = '2022 on 4.8.1 at the 4.8 fixed build';   OsBuild = 20348; Dll = '4.8.9365.0';      Status = 'VULNERABLE' }
        @{ Name = '2016 4.6.2 System.Web';                  OsBuild = 14393; Dll = '4.6.1590.0';      Status = 'VULNERABLE' }
        @{ Name = '2016 has no 4.8.1 row';                  OsBuild = 14393; Dll = '4.8.9366.0';      Status = 'NO_MSRC_FIX' }
        @{ Name = '2012 R2 last ESU build';                 OsBuild = 9600;  Dll = '4.8.4811.0';      Status = 'NO_MSRC_FIX' }
        @{ Name = '2012 R2 even above a fixed build';       OsBuild = 9600;  Dll = '4.8.4813.0';      Status = 'NO_MSRC_FIX' }
        @{ Name = 'Win11 22H2 (22621) out of support';      OsBuild = 22621; Dll = '4.8.9366.0';      Status = 'NO_MSRC_FIX' }
        @{ Name = 'unknown future build 26400';             OsBuild = 26400; Dll = '4.8.9366.0';      Status = 'NO_MSRC_FIX' }
        @{ Name = '4.8.10xxx outside 26H2';                 OsBuild = 26100; Dll = '4.8.10011.0';     Status = 'NO_MSRC_FIX' }
        @{ Name = '4.0.30319 (4.5.x) System.Web';           OsBuild = 26100; Dll = '4.0.30319.42000'; Status = 'NO_MSRC_FIX' }
        @{ Name = 'OS build unreadable (0)';                OsBuild = 0;     Dll = '4.8.9266.0';      Status = 'NO_MSRC_FIX' }
    ) {
        Get-Status ([version]$Dll) $OsBuild | Should -Be $Status
    }

    It 'returns a real $null, not AutomationNull (PS 5.1 would serialise FixedIn as {})' {
        (New-Object psobject -Property @{ FixedIn = Get-FixedBuild ([version]'4.8.4811.0') 9600 } | ConvertTo-Json -Compress) | Should -Be '{"FixedIn":null}'
    }
}

Describe 'Fix KB list' {
    It 'matches the distinct MSRC KBs' -ForEach @(@{ Expected = @($Msrc.KB | Sort-Object -Unique) }) {
        $ast = [Management.Automation.Language.Parser]::ParseFile($Path, [ref]$null, [ref]$null)
        $as  = $ast.Find({ param($n) $n -is [Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -eq '$fixKbs' }, $true)
        @($as.Right.Expression.SafeGetValue() | Sort-Object) | Should -Be $Expected
    }
}
