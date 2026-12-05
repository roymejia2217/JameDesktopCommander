# Nonrelease acceptance of the real restricted host; no desktop effects.
param([switch]$LocalHostRelayFixture, [switch]$LocalComposedFixture, [switch]$DedicatedLabFixture)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$hosted = $env:GITHUB_ACTIONS -eq 'true' -and $env:RUNNER_ENVIRONMENT -eq 'github-hosted'
if ($DedicatedLabFixture) {
    if ($LocalHostRelayFixture -or $LocalComposedFixture -or
        $env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'self-hosted' -or
        $env:GITHUB_EVENT_NAME -ne 'workflow_dispatch' -or
        !$env:GITHUB_REPOSITORY -or $env:GITHUB_REPOSITORY -ieq 'roymejia2217/RDesktopCommander') {
        throw 'E_COMPOSED_DEDICATED_LAB_REQUIRED'
    }
    # The caller's private repository, reviewed environment and disposable
    # runner are infrastructure controls, not production authorization.
    $LocalComposedFixture = $true
} elseif (!$hosted -and (!($LocalHostRelayFixture -or $LocalComposedFixture) -or $env:GITHUB_ACTIONS -eq 'true')) {
    throw 'E_HOST_FIXTURE_ENVIRONMENT'
}
if ($LocalComposedFixture -and ($LocalHostRelayFixture -or $hosted -or
    (Get-Process -Id $PID).SessionId -eq 0 -or ![Environment]::UserInteractive)) {
    throw 'E_COMPOSED_INTERACTIVE_DRIVER_REQUIRED'
}
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
if (!([Security.Principal.WindowsPrincipal]::new($identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'E_HOST_FIXTURE_ADMIN' }
$repo = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
$launcher = 'RDesktopCommanderInteractionLauncher'
$hostService = 'RDesktopCommanderInteractionHost'
$hostAccount = 'NT SERVICE\' + $hostService
$stage = Join-Path $env:ProgramFiles 'RDesktopCommander Managed Candidate'
$hostRoot = Join-Path $stage 'interaction-host'
$launcherExe = Join-Path $stage $(if ($LocalComposedFixture) {'RDesktopCommander.InteractionLauncher.exe'} else {'jdc-interaction-scm-proof.exe'})
$hostExe = Join-Path $hostRoot 'RDesktopCommander.InteractionHost.exe'
$sc = Join-Path $env:SystemRoot 'System32/sc.exe'
$icacls = Join-Path $env:SystemRoot 'System32/icacls.exe'
$node = (Get-Command node.exe -ErrorAction Stop).Source
$admin = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
$system = [Security.Principal.SecurityIdentifier]::new('S-1-5-18')
$id = [Guid]::NewGuid().ToString('N')
$createdStage = $false
$createdLauncher = $false
$createdHost = $false
$ready = $null
$pki = $null
$failure = $null
$cleanupFailure = $null
$composed = @{Account=$null;Password=$null;Client=$null;Task=$null;Process=$null;Selection=$null;Ready=$null;Clicked=$null;Stop=$null;Events=[Collections.Generic.List[Threading.EventWaitHandle]]::new()}
if ($LocalComposedFixture) { . (Join-Path $PSScriptRoot 'support/t011-windows-composed-fixture.ps1') }
function Invoke-Sc([string[]]$arguments) {
    & $sc @arguments | Out-Null
    if ($LASTEXITCODE -ne 0) { throw ('E_HOST_SCM_' + $arguments[0]) }
}
function Invoke-Acl([string[]]$arguments) {
    & $icacls @arguments | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'E_HOST_ACL' }
}
function Set-ExactRoot([string]$path, [Security.Principal.SecurityIdentifier[]]$readers, [switch]$Final) {
    $acl = Get-Acl -LiteralPath $path
    $acl.SetAccessRuleProtection($true,$false)
    foreach ($trustee in @($acl.Access | ForEach-Object IdentityReference | Select-Object -Unique)) { $acl.PurgeAccessRules($trustee) }
    $acl.SetOwner($admin)
    # During staging, inherit ONLY administrator/SYSTEM rights. A directory
    # with no inheritable ACEs falls back to the creating token's default
    # DACL, which can include its logon SID and defeats exact custody.
    $inherit = [Security.AccessControl.InheritanceFlags]::None
    if (!$Final -and (Get-Item -LiteralPath $path -Force).PSIsContainer) {
        $inherit = [Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [Security.AccessControl.InheritanceFlags]::ObjectInherit
    }
    foreach ($entry in @(@{Sid=$admin;Rights='FullControl';Inherit=$inherit},@{Sid=$system;Rights='FullControl';Inherit=$inherit}) +
        @($readers | ForEach-Object { @{Sid=$_;Rights='ReadAndExecute';Inherit=[Security.AccessControl.InheritanceFlags]::None} })) {
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($entry.Sid,[Security.AccessControl.FileSystemRights]$entry.Rights,$entry.Inherit,[Security.AccessControl.PropagationFlags]::None,[Security.AccessControl.AccessControlType]::Allow))
    }
    Set-Acl -LiteralPath $path -AclObject $acl
}
function Remove-OwnedService([string]$name) {
    $controller = Get-Service -Name $name -ErrorAction Stop
    if ($controller.Status -ne [ServiceProcess.ServiceControllerStatus]::Stopped) {
        Stop-Service -Name $name -ErrorAction Stop
        $controller.WaitForStatus([ServiceProcess.ServiceControllerStatus]::Stopped,[TimeSpan]::FromSeconds(20))
    }
    $controller.Dispose()
    Invoke-Sc @('delete',$name)
}
try {
    if ((Test-Path -LiteralPath $stage) -or (Get-Service -Name $launcher,$hostService -ErrorAction SilentlyContinue)) { throw 'E_HOST_FIXTURE_COLLISION' }
    $native = Join-Path $repo 'native/authority-service/target/debug'
    foreach ($source in @((Join-Path $native 'jdc-interaction-scm-proof.exe'),(Join-Path $native 'rdc-interaction-host.exe'),(Join-Path $repo 'dist/interaction-host.bundle.mjs'))) {
        if (!(Test-Path -LiteralPath $source -PathType Leaf)) { throw 'E_HOST_ARTIFACT_MISSING' }
    }
    New-Item -ItemType Directory -Path $stage | Out-Null
    $createdStage = $true
    # The disposable root is protected before any sensitive material is copied.
    Set-ExactRoot $stage @()
    New-Item -ItemType Directory -Path $hostRoot | Out-Null
    Set-ExactRoot $hostRoot @()
    $launcherSource = Join-Path $native $(if ($LocalComposedFixture) {'rdc-interaction-launcher.exe'} else {'jdc-interaction-scm-proof.exe'})
    Copy-Item -LiteralPath $launcherSource -Destination $launcherExe
    if ((Get-FileHash -LiteralPath $launcherSource).Hash -cne (Get-FileHash -LiteralPath $launcherExe).Hash) { throw 'E_LAUNCHER_DIGEST' }
    Copy-Item -LiteralPath (Join-Path $native 'rdc-interaction-host.exe') -Destination $hostExe
    # The native PowerShell cmdlet preserves the literal executable quotes.
    # Passing them through sc.exe under Windows PowerShell 5.1 strips them.
    New-Service -Name $hostService -BinaryPathName ('"' + $hostExe + '"') -StartupType Manual | Out-Null
    $createdHost = $true
    Invoke-Sc @('config',$hostService,'obj=',$hostAccount)
    $configuration = Get-CimInstance Win32_Service -Filter "Name='$hostService'"
    if ($configuration.PathName -cne ('"' + $hostExe + '"') -or
        $configuration.StartName -ine $hostAccount) { throw 'E_HOST_SCM_CONFIG' }
    Invoke-Sc @('sidtype',$hostService,'restricted')
    Invoke-Sc @('privs',$hostService,'SeChangeNotifyPrivilege')
    Invoke-Sc @('sdset',$hostService,'D:P(A;;GA;;;SY)(A;;GA;;;BA)')
    $hostSid = ([Security.Principal.NTAccount]::new($hostAccount)).Translate([Security.Principal.SecurityIdentifier])
    Set-ExactRoot $stage @($hostSid)
    if ($LocalComposedFixture) { Set-ExactRoot $launcherExe @($identity.User) } else { Set-ExactRoot $launcherExe @() }
    # The locked build's isolated esbuild artifact has no external npm
    # modules. Never stage or load the ambient application dependency tree.
    New-Item -ItemType Directory -Path (Join-Path $hostRoot 'dist'),(Join-Path $hostRoot 'runtime'),(Join-Path $hostRoot 'pki') | Out-Null
    Copy-Item -LiteralPath (Join-Path $repo 'dist/interaction-host.bundle.mjs') -Destination (Join-Path $hostRoot 'dist/interaction-host.bundle.mjs')
    Copy-Item -LiteralPath $node -Destination (Join-Path $hostRoot 'runtime/node.exe')
    $pki = Join-Path $stage 'fixture-pki'
    New-Item -ItemType Directory -Path $pki | Out-Null
    Set-ExactRoot $pki @()
    $env:JDC_T011_RELAY_PKI = $pki
    $env:JDC_T011_OPENSSL_BIN = Join-Path $env:ProgramFiles 'Git\usr\bin\openssl.exe'
    & $node (Join-Path $repo 'test/fixtures/inherited-interaction-host.mjs') --prepare
    if ($LASTEXITCODE -ne 0) { throw 'E_HOST_PKI' }
    foreach ($file in @('ca.pem','server.pem','server.key','host.pem')) {
        Copy-Item -LiteralPath (Join-Path $pki $file) -Destination (Join-Path $hostRoot 'pki')
    }
    $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback,0)
    $listener.Start()
    try { $port = $listener.LocalEndpoint.Port } finally { $listener.Stop() }
    [IO.File]::WriteAllText((Join-Path $hostRoot 'pki/port.txt'),[string]$port,[Text.UTF8Encoding]::new($false))
    if (@(Get-ChildItem -LiteralPath $hostRoot -Recurse -Force | Where-Object { $_.Attributes -band [IO.FileAttributes]::ReparsePoint }).Count) { throw 'E_HOST_REPARSE' }
    Invoke-Acl @($hostRoot,'/grant:r','*S-1-5-18:(F)','*S-1-5-32-544:(F)',('*'+$hostSid.Value+':(RX)'),'/T','/Q')
    Invoke-Acl @($hostRoot,'/inheritance:r','/T','/Q')
    Invoke-Acl @($hostRoot,'/setowner','*S-1-5-32-544','/T','/Q')
    # icacls preserves prior inheritable explicit grants on the root; strip
    # those flags after the descendant ACLs have been made independent.
    Set-ExactRoot $hostRoot @($hostSid) -Final
    # Verify critical objects before SCM; the native service verifies every
    # payload descendant again at startup.
    $expected = @('S-1-5-18','S-1-5-32-544',$hostSid.Value)
    foreach ($item in @(Get-Item -LiteralPath $hostRoot,$hostExe,(Join-Path $hostRoot 'runtime/node.exe'),(Join-Path $hostRoot 'dist/interaction-host.bundle.mjs'),(Join-Path $hostRoot 'pki/server.key'))) {
        $acl = Get-Acl -LiteralPath $item.FullName
        $rules = @($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]))
        if (!$acl.AreAccessRulesProtected -or $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -ne $admin.Value -or $rules.Count -ne 3) { throw 'E_HOST_EXACT_ACL' }
        foreach ($rule in $rules) {
            $rights = if ($rule.IdentityReference.Value -eq $hostSid.Value) { 0x1200a9 } else { 0x1f01ff }
            if ($rule.IdentityReference.Value -notin $expected -or $rule.IsInherited -or
                $rule.InheritanceFlags -ne [Security.AccessControl.InheritanceFlags]::None -or
                $rule.PropagationFlags -ne [Security.AccessControl.PropagationFlags]::None -or
                $rule.AccessControlType -ne [Security.AccessControl.AccessControlType]::Allow -or
                [int]$rule.FileSystemRights -ne $rights) { throw 'E_HOST_EXACT_ACL' }
        }
    }
    Write-Output 'HOST_FIXTURE_PROTECTED_PAYLOAD_READY'
    if ($LocalComposedFixture) { Initialize-ComposedFixture }
    New-Service -Name $launcher -BinaryPathName ('"' + $launcherExe + '"') -StartupType Manual | Out-Null
    $createdLauncher = $true
    if ((Get-CimInstance Win32_Service -Filter "Name='$launcher'").PathName -cne ('"' + $launcherExe + '"')) { throw 'E_LAUNCHER_SCM_CONFIG' }
    Invoke-Sc @('sidtype',$launcher,'unrestricted')
    Invoke-Sc @('privs',$launcher,'SeTcbPrivilege/SeAssignPrimaryTokenPrivilege/SeIncreaseQuotaPrivilege/SeImpersonatePrivilege/SeChangeNotifyPrivilege')
    $launcherAcl = 'D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;LC;;;' + $hostSid.Value + ')'
    if ($LocalComposedFixture) {
        $launcherAcl += '(A;;LC;;;' + $identity.User.Value + ')(A;;LC;;;' + $composed.Account.SID.Value + ')'
    }
    Invoke-Sc @('sdset',$launcher,$launcherAcl)
    if ($LocalComposedFixture) {
        Invoke-Sc @('start',$launcher)
        $controller = Get-Service -Name $launcher
        try { $controller.WaitForStatus([ServiceProcess.ServiceControllerStatus]::Running,[TimeSpan]::FromSeconds(10)) }
        finally { $controller.Dispose() }
        Invoke-ComposedOperator
        & $node (Join-Path $repo 'test/fixtures/inherited-interaction-host.mjs') --connect-positive $port ([string]$composed.Selection.pid)
        if ($LASTEXITCODE -ne 0) { throw 'E_COMPOSED_SDK' }
        if (!$composed.Clicked.WaitOne([TimeSpan]::FromSeconds(5))) { throw 'E_COMPOSED_REAL_CLICK_MISSING' }
        Invoke-Sc @('stop',$launcher)
    } else {
    $eventAcl = [Security.AccessControl.EventWaitHandleSecurity]::new()
    foreach ($sid in @($admin,$system)) {
        $eventAcl.AddAccessRule([Security.AccessControl.EventWaitHandleAccessRule]::new($sid,[Security.AccessControl.EventWaitHandleRights]::FullControl,[Security.AccessControl.AccessControlType]::Allow))
    }
    $created = $false
    $eventName = 'Global\RDC-410-' + $id + '-host-ready'
    if ($PSVersionTable.PSEdition -eq 'Desktop') {
        $ready = [Threading.EventWaitHandle]::new($false,[Threading.EventResetMode]::ManualReset,$eventName,[ref]$created,$eventAcl)
    } else {
        $ready = [System.Threading.EventWaitHandleAcl]::Create($false,[Threading.EventResetMode]::ManualReset,$eventName,[ref]$created,$eventAcl)
    }
    if (!$created) { throw 'E_HOST_EVENT_COLLISION' }
    Invoke-Sc @('start',$launcher,'host-relay',$identity.User.Value,$id)
    # Wait on authenticated readiness OR the retained launcher's exit.
    # A terminal rejection must not burn the entire fixture watchdog.
    $launcherState = Get-CimInstance Win32_Service -Filter "Name='$launcher'"
    $launcherProcess = $null
    $exitWait = $null
    $signalled = -1
    try {
        if ($launcherState.ProcessId -gt 0) {
            $launcherProcess = Get-Process -Id $launcherState.ProcessId -ErrorAction SilentlyContinue
            if ($launcherProcess) {
                if ($launcherProcess.Path -ine $launcherExe) { throw 'E_LAUNCHER_PROCESS_ORIGIN' }
                $exitWait = [Threading.EventWaitHandle]::new($false,[Threading.EventResetMode]::ManualReset)
                $exitWait.SafeWaitHandle = [Microsoft.Win32.SafeHandles.SafeWaitHandle]::new($launcherProcess.Handle,$false)
                $signalled = [Threading.WaitHandle]::WaitAny(@($ready,$exitWait),[TimeSpan]::FromSeconds(190))
            }
        }
    } finally {
        if ($exitWait) { $exitWait.Dispose() }
        if ($launcherProcess) { $launcherProcess.Dispose() }
    }
    if ($signalled -ne 0) {
        Get-CimInstance Win32_Service | Where-Object { $_.Name -in @($launcher,$hostService) } | Select-Object Name,State,ExitCode,ServiceSpecificExitCode | Format-Table | Out-String | Write-Output
        throw 'E_HOST_READY'
    }
    & $node (Join-Path $repo 'test/fixtures/inherited-interaction-host.mjs') --connect $port
    if ($LASTEXITCODE -ne 0) { throw 'E_HOST_SDK' }
    }
    foreach ($name in @($launcher,$hostService)) {
        $controller = Get-Service -Name $name
        $controller.WaitForStatus([ServiceProcess.ServiceControllerStatus]::Stopped,[TimeSpan]::FromSeconds(20))
        $controller.Dispose()
        $state = Get-CimInstance Win32_Service -Filter "Name='$name'"
        if ($state.ExitCode -ne 0 -or $state.ServiceSpecificExitCode -ne 0 -or $state.ProcessId -ne 0) { throw 'E_HOST_TERMINAL' }
    }
    $socket = [Net.Sockets.TcpClient]::new()
    try {
        $connected = $false
        try { $socket.Connect([Net.IPAddress]::Loopback,$port); $connected = $true } catch [Net.Sockets.SocketException] { }
        if ($connected) { throw 'E_HOST_LISTENER_REMAINS' }
    } finally { $socket.Dispose() }
    if ($LocalComposedFixture) {
        $null = $composed.Stop.Set()
        if (!$composed.Process.WaitForExit(10000) -or $composed.Process.ExitCode -ne 0) { throw 'E_COMPOSED_CLICK_WITNESS' }
        Write-Output 'T011_WINDOWS_COMPOSED_INTERACTION_EFFECT_PASS_NONRELEASE'
    } else { Write-Output 'T011_WINDOWS_RESTRICTED_INTERACTION_HOST_PASS_NONRELEASE' }
} catch { $failure = $_ } finally {
    foreach ($owned in @(@{Name=$launcher;Created=$createdLauncher},@{Name=$hostService;Created=$createdHost})) {
        if ($owned.Created) {
            try { Remove-OwnedService $owned.Name } catch { if (!$cleanupFailure) { $cleanupFailure = $_ } }
        }
    }
    if ($LocalComposedFixture) {
        try { Remove-ComposedFixture } catch { if (!$cleanupFailure) { $cleanupFailure = $_ } }
    }
    try {
        if ($createdStage) {
            if ((Get-Service -Name $launcher,$hostService -ErrorAction SilentlyContinue)) { throw 'E_HOST_STAGE_IN_USE' }
            if (@(Get-CimInstance Win32_Process | Where-Object { $_.ExecutablePath -and $_.ExecutablePath.StartsWith($stage+'\',[StringComparison]::OrdinalIgnoreCase) }).Count) { throw 'E_HOST_PROCESS_REMAINS' }
            if (@(Get-ChildItem -LiteralPath $stage -Recurse -Force | Where-Object { $_.Attributes -band [IO.FileAttributes]::ReparsePoint }).Count) { throw 'E_HOST_CLEANUP_REPARSE' }
            Remove-Item -LiteralPath $stage -Recurse -Force
        }
    } catch { if (!$cleanupFailure) { $cleanupFailure = $_ } }
    if ($ready) { $ready.Dispose() }
    Remove-Item Env:JDC_T011_RELAY_PKI -ErrorAction SilentlyContinue
}
if ($cleanupFailure) {
    if ($failure) { Write-Output ('HOST_FIXTURE_PRIMARY_FAILURE=' + $failure.FullyQualifiedErrorId) }
    throw $cleanupFailure
}
foreach ($owned in @(@{Name=$launcher;Created=$createdLauncher},@{Name=$hostService;Created=$createdHost})) {
    if ($owned.Created -and ((Get-Service -Name $owned.Name -ErrorAction SilentlyContinue) -or
        (Test-Path -LiteralPath ('HKLM:\SYSTEM\CurrentControlSet\Services\' + $owned.Name)))) {
        throw 'E_HOST_SERVICE_RESIDUE'
    }
}
if ($createdStage -and (Test-Path -LiteralPath $stage)) { throw 'E_HOST_STAGE_RESIDUE' }
if ($failure) { throw $failure }
if ($LocalComposedFixture) { Write-Output 'T011_WINDOWS_COMPOSED_INTERACTION_CLEANUP_PASS_NONRELEASE' }
else { Write-Output 'T011_WINDOWS_RESTRICTED_INTERACTION_HOST_CLEANUP_PASS_NONRELEASE' }
