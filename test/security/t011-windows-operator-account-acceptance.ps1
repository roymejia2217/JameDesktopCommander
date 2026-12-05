# Nonrelease, real cross-principal admission proof. No desktop actions.
param([switch]$LocalOperatorIdentityFixture, [switch]$RollbackAfterRegistration)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$hosted = $env:GITHUB_ACTIONS -eq 'true' -and $env:RUNNER_ENVIRONMENT -eq 'github-hosted'
if (!$hosted -and (!$LocalOperatorIdentityFixture -or $env:GITHUB_ACTIONS -eq 'true')) {
    throw 'E_OPERATOR_PROOF_DISPOSABLE_OR_EXPLICIT_LOCAL_REQUIRED'
}
$principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if (!$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'E_OPERATOR_PROOF_ADMIN_REQUIRED'
}
Import-Module Microsoft.PowerShell.LocalAccounts -ErrorAction Stop
$id = [Guid]::NewGuid().ToString('N')
$service = 'RDesktopCommanderInteractionLauncher'
$sc = Join-Path $env:SystemRoot 'System32/sc.exe'
$stage = Join-Path $env:ProgramFiles ('RDC-410-Operator-' + $id)
$source = Join-Path $PSScriptRoot '../../native/authority-service/target/debug/jdc-interaction-scm-proof.exe'
$exe = Join-Path $stage 'jdc-interaction-scm-proof.exe'
$admin = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
$system = [Security.Principal.SecurityIdentifier]::new('S-1-5-18')
$users = [Collections.Generic.List[object]]::new()
$createdService = $false
$createdStage = $false
$passed = $false
function Invoke-Sc([string[]]$arguments) {
    & $sc @arguments | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'E_OPERATOR_PROOF_SCM_COMMAND' }
}
function New-ProofAccount([string]$prefix) {
    $name = $prefix + $id.Substring(0,8)
    if (Get-LocalUser -Name $name -ErrorAction SilentlyContinue) { throw 'E_OPERATOR_PROOF_ACCOUNT_COLLISION' }
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    $random = [byte[]]::new(32)
    try { $rng.GetBytes($random) } finally { $rng.Dispose() }
    $password = ConvertTo-SecureString ('Aa1!' + [Convert]::ToBase64String($random)) -AsPlainText -Force
    [Array]::Clear($random, 0, $random.Length)
    $account = New-LocalUser -Name $name -Password $password -Description 'Disposable RDC operator identity acceptance'
    $entry = [pscustomobject]@{Name=$name;Sid=$account.SID;Credential=[pscredential]::new("$env:COMPUTERNAME\$name",$password)}
    $users.Add($entry)
    $members = @(Get-LocalGroupMember -SID $admin -ErrorAction Stop)
    if (@($members | Where-Object {$_.SID -eq $account.SID}).Count -ne 0) { throw 'E_OPERATOR_PROOF_ADMIN_ACCOUNT' }
    return $entry
}
function Set-ProofAcl([string]$path) {
    $acl = Get-Acl -LiteralPath $path
    $acl.SetAccessRuleProtection($true,$false)
    foreach ($trustee in @($acl.Access | ForEach-Object IdentityReference | Select-Object -Unique)) {
        $acl.PurgeAccessRules($trustee)
    }
    $acl.SetOwner($admin)
    foreach ($entry in @(@{Sid=$admin;Rights='FullControl'},@{Sid=$system;Rights='FullControl'}) +
        @($users | ForEach-Object {@{Sid=$_.Sid;Rights='ReadAndExecute'}})) {
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
            $entry.Sid,[Security.AccessControl.FileSystemRights]$entry.Rights,[Security.AccessControl.AccessControlType]::Allow))
    }
    Set-Acl -LiteralPath $path -AclObject $acl
}
function Invoke-ProofClient($account,[string]$mode) {
    # Retain the actual OS process handle and never inherit runner secrets.
    $info = [Diagnostics.ProcessStartInfo]::new()
    $info.FileName = $exe
    $info.WorkingDirectory = $stage
    $info.UseShellExecute = $false
    $info.UserName = $account.Name
    $info.Domain = $env:COMPUTERNAME
    $info.Password = $account.Credential.Password
    $info.Arguments = '--operator-identity-client ' + $account.Sid.Value + ' ' + $id + ' ' + $mode
    $info.EnvironmentVariables.Clear()
    $info.EnvironmentVariables['SystemRoot'] = $env:SystemRoot
    $info.EnvironmentVariables['WINDIR'] = $env:SystemRoot
    $child = [Diagnostics.Process]::Start($info)
    if (!$child) { throw 'E_OPERATOR_PROOF_CLIENT_START' }
    try {
        if (!$child.WaitForExit(10000)) {
            $child.Kill()
            if (!$child.WaitForExit(5000)) { throw 'E_OPERATOR_PROOF_CHILD_REMAINS' }
            throw 'E_OPERATOR_PROOF_CLIENT_TIMEOUT'
        }
        if ($child.ExitCode -ne 0) { throw ('E_OPERATOR_PROOF_CLIENT_' + $mode + '_EXIT_' + $child.ExitCode) }
    } finally { $child.Dispose() }
}
try {
    if ((Get-Service -Name $service -ErrorAction SilentlyContinue) -or
        (Test-Path -LiteralPath ('HKLM:\SYSTEM\CurrentControlSet\Services\' + $service)) -or
        (Test-Path -LiteralPath $stage)) {
        throw 'E_OPERATOR_PROOF_COLLISION'
    }
    if (!(Test-Path -LiteralPath $source -PathType Leaf)) { throw 'E_OPERATOR_PROOF_BINARY_MISSING' }
    $operator = New-ProofAccount 'rdcop-'
    $worker = New-ProofAccount 'rdcw-'
    if ($operator.Sid -eq $worker.Sid) { throw 'E_OPERATOR_PROOF_IDENTICAL_ACCOUNTS' }
    New-Item -ItemType Directory -Path $stage | Out-Null
    $createdStage = $true
    Set-ProofAcl $stage
    Copy-Item -LiteralPath $source -Destination $exe
    Set-ProofAcl $exe
    if ((Get-FileHash -LiteralPath $source).Hash -cne (Get-FileHash -LiteralPath $exe).Hash) { throw 'E_OPERATOR_PROOF_DIGEST' }
    Invoke-Sc @('create',$service,'binPath=',('"' + $exe + '"'),'start=','demand','obj=','LocalSystem')
    $createdService = $true
    Invoke-Sc @('sidtype',$service,'unrestricted')
    Invoke-Sc @('privs',$service,'SeTcbPrivilege/SeAssignPrimaryTokenPrivilege/SeIncreaseQuotaPrivilege/SeImpersonatePrivilege/SeChangeNotifyPrivilege')
    # Operator may query the actual SCM process; never start, stop or change it.
    $sddl = 'D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;LC;;;' + $operator.Sid.Value + ')'
    Invoke-Sc @('sdset',$service,$sddl)
    Invoke-Sc @('start',$service,'operator-identity',$operator.Sid.Value,$worker.Sid.Value,$id)
    $controller = Get-Service -Name $service
    try { $controller.WaitForStatus([ServiceProcess.ServiceControllerStatus]::Running,[TimeSpan]::FromSeconds(10)) }
    finally { $controller.Dispose() }
    if ($RollbackAfterRegistration) {
        # Deliberate test-only interruption of a running, not-yet-admitted
        # SCM session. The same cleanup path must revoke and remove it.
        throw 'E_OPERATOR_PROOF_INJECTED_REGISTRATION_ROLLBACK'
    }
    Invoke-ProofClient $worker 'deny'
    Invoke-ProofClient $operator 'allow'
    $controller = Get-Service -Name $service
    try { $controller.WaitForStatus([ServiceProcess.ServiceControllerStatus]::Stopped,[TimeSpan]::FromSeconds(10)) }
    finally { $controller.Dispose() }
    $status = Get-CimInstance Win32_Service -Filter "Name='$service'"
    if ($status.State -ne 'Stopped' -or $status.ExitCode -ne 0 -or $status.ServiceSpecificExitCode -ne 0 -or $status.ProcessId -ne 0) {
        throw ('E_OPERATOR_PROOF_TERMINAL_' + $status.ServiceSpecificExitCode)
    }
    $passed = $true
} catch {
    if (!$RollbackAfterRegistration -or $_.Exception.Message -cne 'E_OPERATOR_PROOF_INJECTED_REGISTRATION_ROLLBACK') { throw }
    $passed = $true
} finally {
    # Each cleanup runs even if another fails. No account or service persists.
    $errors = [Collections.Generic.List[string]]::new()
    if ($createdService) {
        try {
            $controller = Get-Service -Name $service
            try {
                if ($controller.Status -ne 'Stopped') {
                    Stop-Service -Name $service -ErrorAction Stop
                    $controller.WaitForStatus([ServiceProcess.ServiceControllerStatus]::Stopped,[TimeSpan]::FromSeconds(10))
                }
            } finally { $controller.Dispose() }
            Invoke-Sc @('delete',$service)
            if ((Get-Service -Name $service -ErrorAction SilentlyContinue) -or
                @(Get-CimInstance Win32_Service -Filter "Name='$service'" -ErrorAction Stop).Count -or
                (Test-Path -LiteralPath ('HKLM:\SYSTEM\CurrentControlSet\Services\' + $service))) {
                throw 'E_OPERATOR_PROOF_SERVICE_REMAINS'
            }
        } catch { $errors.Add('service') }
    }
    if ($createdStage) {
        try {
            if ((Get-Service -Name $service -ErrorAction SilentlyContinue) -or
                (Test-Path -LiteralPath ('HKLM:\SYSTEM\CurrentControlSet\Services\' + $service))) {
                throw 'E_OPERATOR_PROOF_STAGE_IN_USE'
            }
            $ownedProcesses = @(Get-CimInstance Win32_Process -ErrorAction Stop | Where-Object {
                $_.ExecutablePath -and $_.ExecutablePath.StartsWith($stage + '\', [StringComparison]::OrdinalIgnoreCase)
            })
            if ($ownedProcesses.Count) { throw 'E_OPERATOR_PROOF_PROCESS_REMAINS' }
            Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction Stop
            if (Test-Path -LiteralPath $stage) { throw 'E_OPERATOR_PROOF_STAGE_REMAINS' }
        } catch { $errors.Add('stage') }
    }
    foreach ($account in $users) {
        # The proof creates these exact SIDs. Never delete an unrelated
        # account or profile merely because it has the same display name.
        try {
            $profiles = @(Get-CimInstance Win32_UserProfile -ErrorAction Stop |
                Where-Object SID -ceq $account.Sid.Value)
            foreach ($profile in $profiles) {
                if ($profile.Loaded) { throw 'E_OPERATOR_PROOF_PROFILE_LOADED' }
                Remove-CimInstance -InputObject $profile -ErrorAction Stop
                if (Test-Path -LiteralPath $profile.LocalPath) { throw 'E_OPERATOR_PROOF_PROFILE_FILES_REMAIN' }
            }
            if (@(Get-CimInstance Win32_UserProfile -ErrorAction Stop |
                Where-Object SID -ceq $account.Sid.Value).Count -or
                (Test-Path -LiteralPath ('HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\' + $account.Sid.Value))) {
                throw 'E_OPERATOR_PROOF_PROFILE_REMAINS'
            }
        } catch { $errors.Add('profile') }
        try {
            Remove-LocalUser -SID $account.Sid -ErrorAction Stop
            if (@(Get-LocalUser -ErrorAction Stop | Where-Object SID -eq $account.Sid).Count) {
                throw 'E_OPERATOR_PROOF_ACCOUNT_REMAINS'
            }
        } catch { $errors.Add('account') }
        finally { $account.Credential.Password.Dispose() }
    }
    if ($errors.Count) { throw ('E_OPERATOR_PROOF_CLEANUP_' + ($errors -join '_')) }
}
if (!$passed) { throw 'E_OPERATOR_PROOF_VERDICT' }
if ($RollbackAfterRegistration) {
    Write-Output 'T011_WINDOWS_OPERATOR_REGISTRATION_ROLLBACK_PASS_NONRELEASE'
} else {
    Write-Output 'T011_WINDOWS_OPERATOR_DISTINCT_ACCOUNT_PASS_NONRELEASE'
}
Write-Output 'T011_WINDOWS_OPERATOR_ACCOUNT_CLEANUP_PASS_NONRELEASE'
