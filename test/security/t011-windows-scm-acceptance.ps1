# C4m: CI-only SCM acceptance. Not a production installer.
param([string] $StorageDrive, [string] $StorageGuid, [string] $StorageImage, [string] $ManagedHostInput, [string] $OfficialTunnelBinary)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or
    $env:RUNNER_OS -ne 'Windows' -or -not $env:ProgramData) {
    throw 'E_SCM_EPHEMERAL_WINDOWS_RUNNER_REQUIRED'
}
$storageOnly = [bool]$StorageDrive
$managedHost = [bool]$ManagedHostInput
if ($managedHost -ne [bool]$OfficialTunnelBinary -or ($managedHost -and $storageOnly)) { throw 'E_SCM_MANAGED_INPUT' }
if ($managedHost) {
    if ($env:GITHUB_REPOSITORY -ne 'roymejia2217/RDesktopCommander' -or -not $env:RUNNER_TEMP) { throw 'E_SCM_MANAGED_RUNNER' }
    $inputItem = Get-Item -LiteralPath $ManagedHostInput
    $expectedBinary = Join-Path $env:RUNNER_TEMP 'jdc-t011-official-tunnel-client/tunnel-client.exe'
    if (-not $inputItem.PSIsContainer -or ($inputItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        $inputItem.Parent.FullName -ne [IO.Path]::GetFullPath($env:RUNNER_TEMP) -or
        $inputItem.Name -notmatch '^jdc-t011-win-host-[0-9]+$' -or
        [IO.Path]::GetFullPath($OfficialTunnelBinary) -ne [IO.Path]::GetFullPath($expectedBinary)) { throw 'E_SCM_MANAGED_PATH' }
}
if ($storageOnly -ne [bool]$StorageGuid -or $storageOnly -ne [bool]$StorageImage) {
    throw 'E_SCM_STORAGE_INPUT_INCOMPLETE'
}
function Assert-ScmStorageVolume {
    # Accept only the disposable VHD created by the existing hosted controller.
    $imageRoot = [IO.Path]::GetFullPath($env:ProgramData).TrimEnd('\') + '\'
    $imagePath = [IO.Path]::GetFullPath($StorageImage)
    if (-not $imagePath.StartsWith($imageRoot, [StringComparison]::OrdinalIgnoreCase) -or
        $imagePath.Substring($imageRoot.Length) -notmatch '^JDC-148-STORAGE-(?<id>[0-9a-f]{32})\\backing-image\\JDC-148-\k<id>\.vhdx$' -or
        $StorageDrive -notmatch '^[R-W]:\\$' -or $StorageGuid -notmatch '^\\\\\?\\Volume\{[0-9a-fA-F-]{36}\}\\$') {
        throw 'E_SCM_STORAGE_FIXTURE_IDENTITY'
    }
    $image = Get-DiskImage -ImagePath $imagePath -ErrorAction Stop
    $disks = @($image | Get-Disk -ErrorAction Stop)
    $part = Get-Partition -DriveLetter $StorageDrive.Substring(0,1) -ErrorAction Stop
    if (-not $image.Attached -or $disks.Count -ne 1 -or
        $disks[0].IsBoot -or $disks[0].IsSystem -or $disks[0].Size -ne 128MB -or
        $disks[0].Number -ne $part.DiskNumber -or $StorageGuid -notin $part.AccessPaths -or
        (Get-Volume -DriveLetter $StorageDrive.Substring(0,1)).FileSystem -ne 'NTFS' -or
        (Test-Path -LiteralPath (Join-Path $StorageDrive '.jdc-state'))) {
        throw 'E_SCM_STORAGE_FIXTURE_NOT_FRESH'
    }
}
if ($storageOnly) { Assert-ScmStorageVolume }
$serviceName = 'RDesktopCommanderAuthority'
$virtualAccount = "NT SERVICE\$serviceName"
$sc = (Get-Command sc.exe -ErrorAction Stop).Source
$stage = Join-Path $env:ProgramData ('JDC-T011-SCM-' + [guid]::NewGuid().ToString('N'))
$binary = Join-Path $stage 'jdc-authority-scm.exe'
$built = Join-Path (Get-Location).Path 'native/authority-service/target/debug/jdc-authority-scm.exe'
$proofBuilt = Join-Path (Get-Location).Path 'native/authority-service/target/debug/jdc-authority-scm-issued-proof.exe'
$clientBuilt = Join-Path (Get-Location).Path 'native/authority-service/target/debug/jdc-authority-scm-issued-client.exe'
$proofBinary = Join-Path $stage 'jdc-authority-scm-issued-proof.exe'
$clientBinary = Join-Path $stage 'jdc-authority-scm-issued-client.exe'
$created = $false
$issuerName = 'RDesktopCommanderIssuer'
$issuerAccount = "NT SERVICE\$issuerName"
$issuerCreated = $false
$hostCreated = $false
$hostStageCreated = $false
$hostName = 'RDesktopCommanderOfficialHost'
$hostAccount = "NT SERVICE\$hostName"
$hostStage = Join-Path $env:ProgramData ('JDC-T011-OFFICIAL-HOST-' + (Split-Path $stage -Leaf).Substring('JDC-T011-SCM-'.Length))
if ($managedHost -and ((Get-Service -Name $hostName -ErrorAction SilentlyContinue) -or (Test-Path -LiteralPath $hostStage))) { throw 'E_SCM_HOST_PREEXISTS' }
if (Get-Service -Name $issuerName -ErrorAction SilentlyContinue) {
    throw 'E_SCM_ISSUER_PREEXISTS'
}
foreach ($file in @($built, $proofBuilt, $clientBuilt)) {
    if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { throw 'E_SCM_BINARY_NOT_BUILT' }
}
if (Get-Service -Name $serviceName -ErrorAction SilentlyContinue) {
    throw 'E_SCM_SERVICE_PREEXISTS'
}
function Set-RestrictedAcl([string] $target, [bool] $directory, $virtualSid) {
    $acl = Get-Acl -LiteralPath $target
    $acl.SetAccessRuleProtection($true, $false)
    $inherit = [System.Security.AccessControl.InheritanceFlags]::None
    if ($directory) {
        $inherit = [System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor
            [System.Security.AccessControl.InheritanceFlags]::ObjectInherit
    }
    foreach ($entry in @(
        @{ Sid = [System.Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'); Rights = [System.Security.AccessControl.FileSystemRights]::FullControl },
        @{ Sid = [System.Security.Principal.SecurityIdentifier]::new('S-1-5-18'); Rights = [System.Security.AccessControl.FileSystemRights]::FullControl },
        @{ Sid = $virtualSid; Rights = [System.Security.AccessControl.FileSystemRights]::ReadAndExecute }
    )) {
        $rule = [System.Security.AccessControl.FileSystemAccessRule]::new(
            $entry.Sid, $entry.Rights,
            $inherit, [System.Security.AccessControl.PropagationFlags]::None,
            [System.Security.AccessControl.AccessControlType]::Allow)
        $acl.SetAccessRule($rule)
    }
    Set-Acl -LiteralPath $target -AclObject $acl
    if (-not (Get-Acl -LiteralPath $target).AreAccessRulesProtected) {
        throw 'E_SCM_INHERITANCE_NOT_PROTECTED'
    }
}
$attackerName = 'jdc-ci-scm-att'
$createdAttacker = $false
if (Get-LocalUser -Name $attackerName -ErrorAction SilentlyContinue) {
    throw 'E_SCM_ATTACKER_ACCOUNT_PREEXISTS'
}
$descriptorPath = Join-Path (Get-Location).Path 'packaging/experimental/windows/jdc-authority-service.sddl'
$expectedSddl = (Get-Content -LiteralPath $descriptorPath -Raw -ErrorAction Stop).Trim()

function Get-ScmDescriptor([string] $name = $serviceName) {
    $result = @(& $sc sdshow $name)
    if ($LASTEXITCODE -ne 0) { throw 'E_SCM_SDSHOW_FAILED' }
    $sddl = @($result | Where-Object { $_.Trim() -match '^[DOGS]:' } | Select-Object -First 1)
    if ($sddl.Count -ne 1) { throw 'E_SCM_SDDL_MISSING' }
    return $sddl[0].Trim()
}
function Assert-ScmDacl([string] $sddl) {
    $security = [System.Security.AccessControl.RawSecurityDescriptor]::new($sddl)
    if (-not ($security.ControlFlags -band
        [System.Security.AccessControl.ControlFlags]::DiscretionaryAclProtected)) {
        throw 'E_SCM_DACL_NOT_PROTECTED'
    }
    $rights = @{
        'S-1-5-18' = 0xF01FF
        'S-1-5-32-544' = 0xF01FF
        'S-1-5-11' = 0x2008D
    }
    if ($null -eq $security.DiscretionaryAcl -or
        $security.DiscretionaryAcl.Count -ne $rights.Count) {
        throw 'E_SCM_ACL_UNEXPECTED_GRANT'
    }
    foreach ($ace in $security.DiscretionaryAcl) {
        if ($ace.AceType -ne [System.Security.AccessControl.AceType]::AccessAllowed -or
            -not $rights.ContainsKey($ace.SecurityIdentifier.Value) -or
            $ace.AccessMask -ne $rights[$ace.SecurityIdentifier.Value] -or
            $ace.AceFlags -ne [System.Security.AccessControl.AceFlags]::None) {
            throw 'E_SCM_ACL_UNEXPECTED_GRANT'
        }
    }
}
# The proof rendezvous is administrator-owned; only the fixed issuer may
# write inside handoff, and the independent authority is a read-only observer.
function Assert-DualRoleAcl([string] $target, $authoritySid, $issuerSid, [System.Security.AccessControl.FileSystemRights] $issuerRights, [bool] $protected, [string[]] $owners = @()) {
    $acl = Get-Acl -LiteralPath $target
    if ($owners.Count -ne 0 -and $acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value -notin $owners) { throw 'E_SCM_SDK_STAGE_OWNER' }
    if ($protected -and -not $acl.AreAccessRulesProtected) { throw 'E_SCM_HANDOFF_ACL_INHERITED' }
    $sync = [System.Security.AccessControl.FileSystemRights]::Synchronize
    $expected = @{
        'S-1-5-32-544' = [int][System.Security.AccessControl.FileSystemRights]::FullControl
        'S-1-5-18' = [int][System.Security.AccessControl.FileSystemRights]::FullControl
        $authoritySid.Value = [int]([System.Security.AccessControl.FileSystemRights]::ReadAndExecute -bor $sync)
        $issuerSid.Value = [int]($issuerRights -bor $sync)
    }
    $rules = @($acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]))
    if ($rules.Count -ne $expected.Count) { throw 'E_SCM_HANDOFF_ACL_UNEXPECTED_GRANT' }
    $seen = @{}
    foreach ($rule in $rules) {
        $sid = $rule.IdentityReference.Value
        if ($seen.ContainsKey($sid) -or -not $expected.ContainsKey($sid) -or
            $rule.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Allow -or
            [int]$rule.FileSystemRights -ne $expected[$sid]) {
            throw 'E_SCM_HANDOFF_ACL_UNEXPECTED_GRANT'
        }
        $seen[$sid] = $true
    }
}
function Set-DualRoleAcl([string] $target, [bool] $directory, $authoritySid, $issuerSid, [System.Security.AccessControl.FileSystemRights] $issuerRights) {
    $acl = Get-Acl -LiteralPath $target
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($rule in @($acl.GetAccessRules($true, $false, [System.Security.Principal.SecurityIdentifier]))) {
        $acl.RemoveAccessRuleSpecific($rule)
    }
    $inherit = [System.Security.AccessControl.InheritanceFlags]::None
    if ($directory) {
        $inherit = [System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor
            [System.Security.AccessControl.InheritanceFlags]::ObjectInherit
    }
    foreach ($entry in @(
        @{ Sid = [System.Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'); Rights = [System.Security.AccessControl.FileSystemRights]::FullControl },
        @{ Sid = [System.Security.Principal.SecurityIdentifier]::new('S-1-5-18'); Rights = [System.Security.AccessControl.FileSystemRights]::FullControl },
        @{ Sid = $authoritySid; Rights = [System.Security.AccessControl.FileSystemRights]::ReadAndExecute },
        @{ Sid = $issuerSid; Rights = $issuerRights }
    )) {
        $acl.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new(
            $entry.Sid, $entry.Rights, $inherit, [System.Security.AccessControl.PropagationFlags]::None,
            [System.Security.AccessControl.AccessControlType]::Allow))
    }
    Set-Acl -LiteralPath $target -AclObject $acl
    Assert-DualRoleAcl $target $authoritySid $issuerSid $issuerRights $true
}

function Wait-ManagedSdkReady([string] $state, $issuerSid, $authoritySid, [System.Security.AccessControl.FileSystemRights] $rights) {
    $marker = Join-Path $state 'host-ready'
    $watcher = [IO.FileSystemWatcher]::new($state, 'host-ready')
    try {
        $watcher.NotifyFilter = [IO.NotifyFilters]::FileName
        $watcher.EnableRaisingEvents = $true
        if (-not (Test-Path -LiteralPath $marker)) {
            $null = $watcher.WaitForChanged([IO.WatcherChangeTypes]'Created, Renamed', 8000)
        }
        if (-not (Test-Path -LiteralPath $marker -PathType Leaf)) { throw 'E_SCM_MANAGED_SDK_NOT_READY' }
        $item = Get-Item -LiteralPath $marker
        if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
            $item.Length -ne 21 -or [IO.File]::ReadAllText($marker) -cne 'JDC_MANAGED_SDK_READY') { throw 'E_SCM_MANAGED_SDK_READY_FORMAT' }
        Assert-DualRoleAcl $marker $authoritySid $issuerSid $rights $false @($issuerSid.Value)
    } finally {
        $watcher.Dispose()
    }
}
function Set-OfficialHostAcl([string] $target, [bool] $directory, $hostSid, [System.Security.AccessControl.FileSystemRights] $rights) {
    $acl = Get-Acl -LiteralPath $target
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($rule in @($acl.GetAccessRules($true, $false, [System.Security.Principal.SecurityIdentifier]))) { $acl.RemoveAccessRuleSpecific($rule) }
    $inherit = [System.Security.AccessControl.InheritanceFlags]::None
    if ($directory) { $inherit = [System.Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit' }
    $expected = @{ 'S-1-5-32-544' = [int][System.Security.AccessControl.FileSystemRights]::FullControl; 'S-1-5-18' = [int][System.Security.AccessControl.FileSystemRights]::FullControl; $hostSid.Value = [int]($rights -bor [System.Security.AccessControl.FileSystemRights]::Synchronize) }
    foreach ($entry in $expected.GetEnumerator()) {
        $sid = [System.Security.Principal.SecurityIdentifier]::new($entry.Key)
        $acl.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new($sid, [System.Security.AccessControl.FileSystemRights]$entry.Value, $inherit, [System.Security.AccessControl.PropagationFlags]::None, [System.Security.AccessControl.AccessControlType]::Allow))
    }
    Set-Acl -LiteralPath $target -AclObject $acl
    $actual = Get-Acl -LiteralPath $target
    $rules = @($actual.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]))
    if (-not $actual.AreAccessRulesProtected -or $rules.Count -ne 3 -or $actual.GetOwner([System.Security.Principal.SecurityIdentifier]).Value -notin @('S-1-5-18','S-1-5-32-544',[System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value)) { throw 'E_SCM_HOST_ACL' }
    foreach ($rule in $rules) {
        $sid = $rule.IdentityReference.Value
        if (-not $expected.ContainsKey($sid) -or [int]$rule.FileSystemRights -ne $expected[$sid] -or $rule.AccessControlType -ne 'Allow') { throw 'E_SCM_HOST_ACL' }
        $expected.Remove($sid)
    }
}
function Invoke-ScmAsAttacker([pscredential] $identity, [string[]] $arguments) {
    $child = Start-Process -FilePath $sc -Credential $identity -ArgumentList $arguments -WorkingDirectory $env:windir -PassThru -Wait -ErrorAction Stop
    if ($null -eq $child.ExitCode) { throw 'E_SCM_ATTACKER_EXIT_UNAVAILABLE' }
    return [int]$child.ExitCode
}

$primaryFailure = $null
try {
    New-Item -ItemType Directory -Path $stage -ErrorAction Stop | Out-Null
    & $sc create $serviceName 'type=' 'own' 'start=' 'demand' 'binPath=' $binary | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'E_SCM_CREATE_FAILED' }
    $created = $true
    & $sc config $serviceName 'obj=' $virtualAccount | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'E_SCM_VIRTUAL_ACCOUNT_CONFIG_FAILED' }
    & $sc sidtype $serviceName restricted | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'E_SCM_RESTRICTED_SID_CONFIG_FAILED' }
    # The experimental service object has a protected, version-controlled
    # DACL. Do not rely on installation-dependent SCM defaults.
    Assert-ScmDacl $expectedSddl
    & $sc sdset $serviceName $expectedSddl | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'E_SCM_SDSET_FAILED' }
    $baselineDescriptor = Get-ScmDescriptor
    Assert-ScmDacl $baselineDescriptor
    $virtualSid = ([System.Security.Principal.NTAccount]::new($virtualAccount)).Translate(
        [System.Security.Principal.SecurityIdentifier])
    Set-RestrictedAcl $stage $true $virtualSid
    Copy-Item -LiteralPath $built -Destination $binary -ErrorAction Stop
    Copy-Item -LiteralPath $proofBuilt -Destination $proofBinary -ErrorAction Stop
    Copy-Item -LiteralPath $clientBuilt -Destination $clientBinary -ErrorAction Stop
    foreach ($installed in @($binary, $proofBinary, $clientBinary)) {
        Set-RestrictedAcl $installed $false $virtualSid
    }
    if ((Get-FileHash -LiteralPath $built -Algorithm SHA256).Hash -ne
        (Get-FileHash -LiteralPath $binary -Algorithm SHA256).Hash -or
        (Get-FileHash -LiteralPath $proofBuilt -Algorithm SHA256).Hash -ne
        (Get-FileHash -LiteralPath $proofBinary -Algorithm SHA256).Hash -or
        (Get-FileHash -LiteralPath $clientBuilt -Algorithm SHA256).Hash -ne
        (Get-FileHash -LiteralPath $clientBinary -Algorithm SHA256).Hash) {
        throw 'E_SCM_BINARY_PROVENANCE_MISMATCH'
    }

    # A real, separate non-administrator token must prove that safe reads
    # work and privileged SCM operations are denied by the object DACL.
    $secretText = 'Aa1!' + [Convert]::ToBase64String(
        [System.Security.Cryptography.RandomNumberGenerator]::GetBytes(32))
    $secret = ConvertTo-SecureString -String $secretText -AsPlainText -Force
    $attackerAccount = New-LocalUser -Name $attackerName -Password $secret -PasswordNeverExpires -UserMayNotChangePassword -Description 'Disposable T011 SCM DACL security acceptance'
    $createdAttacker = $true
    $adminSid = [System.Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
    $administrators = @(Get-LocalGroupMember -SID $adminSid -ErrorAction Stop)
    if ($administrators.SID.Value -contains $attackerAccount.SID.Value) {
        throw 'E_SCM_ATTACKER_ADMINISTRATOR'
    }
    $attackerCredential = [pscredential]::new("$env:COMPUTERNAME\$attackerName", $secret)
    foreach ($safe in @(@('query', $serviceName), @('qc', $serviceName))) {
        if ((Invoke-ScmAsAttacker $attackerCredential $safe) -ne 0) {
            throw 'E_SCM_ATTACKER_QUERY_FAILED'
        }
    }
    foreach ($attack in @(
        @('config', $serviceName, 'start=', 'auto'),
        @('start', $serviceName),
        @('stop', $serviceName),
        @('sdset', $serviceName, $expectedSddl),
        @('delete', $serviceName)
    )) {
        # Require the exact Win32 ERROR_ACCESS_DENIED (5); a missing
        # service, malformed arguments or a broken test process is NOT proof.
        if ((Invoke-ScmAsAttacker $attackerCredential $attack) -ne 5) {
            throw 'E_SCM_ATTACKER_MUTATION_SUCCEEDED'
        }
    }
    if ((Get-ScmDescriptor) -ne $baselineDescriptor) {
        throw 'E_SCM_SERVICE_DACL_CHANGED'
    }
    $config = Get-CimInstance Win32_Service -Filter "Name='$serviceName'"
    if ($null -eq $config -or $config.StartName -ne $virtualAccount -or
        $config.StartMode -ne 'Manual' -or $config.ServiceType -ne 'Own Process') {
        throw 'E_SCM_SERVICE_IDENTITY_OR_CONFIG_MISMATCH'
    }
    # Interactive launches must fail with the exact dispatcher/identity-denial
    # exit code, not an arbitrary crash or an unavailable exit observation.
    foreach ($fixture in @(
        @{ Image = $binary; ErrorCode = 'E_SCM_INTERACTIVE_LAUNCH_NOT_DENIED' },
        @{ Image = $proofBinary; ErrorCode = 'E_SCM_INTERACTIVE_PROOF_NOT_DENIED' },
        @{ Image = $clientBinary; ErrorCode = 'E_SCM_INTERACTIVE_CHILD_NOT_DENIED' }
    )) {
        $direct = Start-Process -FilePath $fixture.Image -PassThru -Wait -ErrorAction Stop
        if ($null -eq $direct.ExitCode -or [int]$direct.ExitCode -ne 1) {
            throw $fixture.ErrorCode
        }
    }

    # sc.exe may return success or failure as the service transitions rapidly;
    # neither return value proves correctness. Inspect the *final SCM state*.
    & $sc start $serviceName | Out-Null
    $controller = Get-Service -Name $serviceName -ErrorAction Stop
    $controller.WaitForStatus(
        [System.ServiceProcess.ServiceControllerStatus]::Stopped,
        [timespan]::FromSeconds(15))
    $state = Get-CimInstance Win32_Service -Filter "Name='$serviceName'"
    if ($null -eq $state -or $state.State -ne 'Stopped' -or
        $state.ExitCode -ne 1066) {
        throw 'E_SCM_WRONG_DENIAL_REASON'
    }
    # Codes 2, 4 and 5 are NOT accepted: identity, SID/group boundary and
    # native token-query failures cannot be recorded as an SCM security pass.
    # 3 is fail-closed but means the privilege baseline is STILL unreviewed.
    if ($state.ServiceSpecificExitCode -notin @(1, 3)) {
        throw 'E_SCM_TOKEN_OBSERVATION_INVALID'
    }
    if ($state.ProcessId -ne 0) { throw 'E_SCM_PROCESS_STILL_RUNNING' }
    if ($state.ServiceSpecificExitCode -eq 3) {
        Write-Output 'E_SCM_PRIVILEGE_BASELINE_UNREVIEWED: deny-only, non-release'
    }
    Write-Output 'T011-C4o SCM token audit reached terminal denial: PASS (non-release)'

    # The same real SCM identity now issues a protected child from the
    # administrator-owned staging directory; it never enters RUNNING.
    & $sc config $serviceName 'binPath=' $proofBinary | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'E_SCM_PROOF_IMAGE_CONFIGURATION_FAILED' }
    $configured = Get-CimInstance Win32_Service -Filter "Name='$serviceName'"
    if ($null -eq $configured -or $configured.PathName -ne $proofBinary) {
        throw 'E_SCM_PROOF_IMAGE_NOT_PINNED'
    }
    & $sc start $serviceName | Out-Null
    $controller = Get-Service -Name $serviceName -ErrorAction Stop
    $controller.WaitForStatus(
        [System.ServiceProcess.ServiceControllerStatus]::Stopped,
        [timespan]::FromSeconds(15))
    $issuedState = Get-CimInstance Win32_Service -Filter "Name='$serviceName'"
    if ($null -eq $issuedState -or $issuedState.State -ne 'Stopped' -or
        $issuedState.ExitCode -ne 1066 -or $issuedState.ServiceSpecificExitCode -ne 6 -or
        $issuedState.ProcessId -ne 0) {
        throw 'E_SCM_REAL_ISSUED_CHILD_PROOF_FAILED'
    }
    if ((Get-ScmDescriptor) -ne $baselineDescriptor) {
        throw 'E_SCM_PROOF_SERVICE_DACL_CHANGED'
    }
    & $sc config $serviceName 'binPath=' $binary | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'E_SCM_ORIGINAL_IMAGE_RESTORE_FAILED' }
    Write-Output 'T011-C4o SCM-issued protected child: PASS (non-release, no MCP authorization)'

    # Two fixed, separate SCM virtual accounts; no token-launch or debug
    # privileges. The issuer retains its suspended child until the observer
    # has proved limited access and all negative kernel access checks.
    $issuerCommand = '"' + $proofBinary + '" --issuer-observer-proof'
    $observerCommand = '"' + $proofBinary + '" --authority-observer-proof'
    & $sc create $issuerName 'type=' 'own' 'start=' 'demand' 'binPath=' $issuerCommand | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'E_SCM_ISSUER_CREATE_FAILED' }
    $issuerCreated = $true
    & $sc config $issuerName 'obj=' $issuerAccount | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'E_SCM_ISSUER_ACCOUNT_FAILED' }
    & $sc sidtype $issuerName restricted | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'E_SCM_ISSUER_RESTRICTED_SID_FAILED' }
    & $sc sdset $issuerName $expectedSddl | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'E_SCM_ISSUER_SDSET_FAILED' }
    Assert-ScmDacl (Get-ScmDescriptor $issuerName)
    foreach ($name in @($issuerName, $serviceName)) {
        & $sc privs $name SeChangeNotifyPrivilege | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'E_SCM_FIXTURE_PRIVILEGE_RESTRICTION_FAILED' }
    }
    $issuerSid = ([System.Security.Principal.NTAccount]::new($issuerAccount)).Translate(
        [System.Security.Principal.SecurityIdentifier])
    if ($issuerSid.Value -eq $virtualSid.Value) { throw 'E_SCM_IDENTITIES_NOT_DISTINCT' }
    $rx = [System.Security.AccessControl.FileSystemRights]::ReadAndExecute
    $modify = [System.Security.AccessControl.FileSystemRights]::Modify
    Set-DualRoleAcl $stage $true $virtualSid $issuerSid $rx
    foreach ($installed in @($proofBinary, $clientBinary)) {
        Set-DualRoleAcl $installed $false $virtualSid $issuerSid $rx
    }
    $handoff = Join-Path $stage 'handoff'
    New-Item -ItemType Directory -Path $handoff -ErrorAction Stop | Out-Null
    Set-DualRoleAcl $handoff $true $virtualSid $issuerSid $modify
    # Stage exact built runtime and locked dependencies before the third
    # scenario. No code or module directory is writable by either role.
    $sdk = Join-Path $stage 'sdk-read'
    $sdkState = Join-Path $stage 'sdk-state'
    $authorityRead = Join-Path $stage 'authority-read'
    foreach ($directory in @($sdk, $sdkState, $authorityRead)) {
        New-Item -ItemType Directory -Path $directory -ErrorAction Stop | Out-Null
    }
    Set-DualRoleAcl $sdk $true $virtualSid $issuerSid $rx
    Set-DualRoleAcl $sdkState $true $virtualSid $issuerSid $modify
    Set-RestrictedAcl $authorityRead $true $virtualSid
    $sentinel = Join-Path $authorityRead 'sentinel.bin'
    [IO.File]::WriteAllBytes($sentinel, [Text.Encoding]::ASCII.GetBytes('SERVICE_DOMAIN_BYTES'))
    Set-RestrictedAcl $sentinel $false $virtualSid
    if ($managedHost) {
        $hostProof = Join-Path $hostStage 'jdc-authority-scm-issued-proof.exe'
        $hostCommand = '"' + $hostProof + '" --official-host-proof'
        New-Item -ItemType Directory -Path $hostStage | Out-Null
        $hostStageCreated = $true
        & $sc create $hostName 'type=' 'own' 'start=' 'demand' 'binPath=' $hostCommand | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'E_SCM_HOST_CREATE' }
        $hostCreated = $true
        & $sc config $hostName 'obj=' $hostAccount | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'E_SCM_HOST_ACCOUNT' }
        & $sc sidtype $hostName restricted | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'E_SCM_HOST_RESTRICTED' }
        & $sc privs $hostName SeChangeNotifyPrivilege | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'E_SCM_HOST_PRIVILEGES' }
        & $sc sdset $hostName $expectedSddl | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'E_SCM_HOST_DACL' }
        Assert-ScmDacl (Get-ScmDescriptor $hostName)
        $hostSid = ([System.Security.Principal.NTAccount]::new($hostAccount)).Translate([System.Security.Principal.SecurityIdentifier])
        if ($hostSid.Value -in @($virtualSid.Value,$issuerSid.Value)) { throw 'E_SCM_HOST_IDENTITY' }
        if ((Invoke-ScmAsAttacker $attackerCredential @('start',$hostName)) -ne 5) { throw 'E_SCM_HOST_ATTACKER_START' }
        Set-OfficialHostAcl $hostStage $true $hostSid $rx
        $hostState = Join-Path $hostStage 'state'
        $sdkPki = Join-Path $stage 'sdk-pki'
        $sdkManagedState = Join-Path $stage 'sdk-managed-state'
        foreach ($directory in @($hostState,$sdkPki,$sdkManagedState)) { New-Item -ItemType Directory -Path $directory | Out-Null }
        Set-OfficialHostAcl $hostState $true $hostSid $modify
        Set-DualRoleAcl $sdkPki $true $virtualSid $issuerSid $rx
        Set-DualRoleAcl $sdkManagedState $true $virtualSid $issuerSid $modify
        foreach ($entry in @(@{Source=$proofBuilt;Name='jdc-authority-scm-issued-proof.exe'},@{Source=$OfficialTunnelBinary;Name='tunnel-client.exe'})) {
            $sourceItem = Get-Item -LiteralPath $entry.Source
            if ($sourceItem.PSIsContainer -or ($sourceItem.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'E_SCM_HOST_IMAGE' }
            $destination = Join-Path $hostStage $entry.Name
            Copy-Item -LiteralPath $entry.Source -Destination $destination
            Set-OfficialHostAcl $destination $false $hostSid $rx
            if ((Get-FileHash -LiteralPath $entry.Source).Hash -ne (Get-FileHash -LiteralPath $destination).Hash) { throw 'E_SCM_HOST_IMAGE_HASH' }
        }
        foreach ($name in @('ca.pem','host.pem','host.key','api.key','server.pem','server.key','host-plan.txt')) {
            $source = Join-Path $ManagedHostInput $name
            $item = Get-Item -LiteralPath $source
            if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $item.Length -lt 1 -or $item.Length -gt 32768) { throw 'E_SCM_HOST_PKI_INPUT' }
            if ($name -notin @('server.pem','server.key')) {
                $destination = Join-Path $hostStage $name
                Copy-Item -LiteralPath $source -Destination $destination
                Set-OfficialHostAcl $destination $false $hostSid $rx
            }
            if ($name -notin @('host.key','api.key')) {
                $destination = Join-Path $sdkPki $name
                Copy-Item -LiteralPath $source -Destination $destination
                Set-DualRoleAcl $destination $false $virtualSid $issuerSid $rx
            }
            if ($name -in @('host.key','api.key','server.key')) { Remove-Item -LiteralPath $source -Force }
        }
        $hostConfig = Get-CimInstance Win32_Service -Filter "Name='$hostName'"
        if ($null -eq $hostConfig -or $hostConfig.PathName -ne $hostCommand -or $hostConfig.StartName -ne $hostAccount -or $hostConfig.StartMode -ne 'Manual') { throw 'E_SCM_HOST_CONFIG' }
    }
    $node = (Get-Command node.exe -ErrorAction Stop).Source
    if (-not [IO.Path]::IsPathFullyQualified($node)) { throw 'E_SCM_SDK_NODE_NOT_ABSOLUTE' }
    $runtimeFiles = @(
        @{ Source = $node; Destination = (Join-Path $sdk 'node.exe') },
        @{ Source = (Join-Path (Get-Location).Path 'package.json'); Destination = (Join-Path $sdk 'package.json') }
    )
    foreach ($entry in $runtimeFiles) {
        $item = Get-Item -LiteralPath $entry.Source -ErrorAction Stop
        if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'E_SCM_SDK_IMAGE_CUSTODY' }
        Copy-Item -LiteralPath $entry.Source -Destination $entry.Destination -ErrorAction Stop
        Assert-DualRoleAcl $entry.Destination $virtualSid $issuerSid $rx $false
        if ((Get-FileHash -LiteralPath $entry.Source -Algorithm SHA256).Hash -ne (Get-FileHash -LiteralPath $entry.Destination -Algorithm SHA256).Hash) { throw 'E_SCM_SDK_IMAGE_PROVENANCE' }
    }
    foreach ($tree in @('dist', 'node_modules')) {
        $source = Join-Path (Get-Location).Path $tree
        $sourceItem = Get-Item -LiteralPath $source -ErrorAction Stop
        if (-not $sourceItem.PSIsContainer -or ($sourceItem.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'E_SCM_SDK_SOURCE_CUSTODY' }
        $sourceEntries = @(Get-ChildItem -LiteralPath $source -Recurse -Force -ErrorAction Stop)
        if ($sourceEntries | Where-Object { $_.Attributes -band [IO.FileAttributes]::ReparsePoint }) { throw 'E_SCM_SDK_SOURCE_REPARSE' }
        Copy-Item -LiteralPath $source -Destination (Join-Path $sdk $tree) -Recurse -Force -ErrorAction Stop
    }
    if ($storageOnly) {
        # Reconfirm backing identity immediately before touching the ACL.
        Assert-ScmStorageVolume
        $acl = Get-Acl -LiteralPath $StorageDrive
        $owner = [System.Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
        $acl.SetOwner($owner)
        $acl.SetAccessRuleProtection($true, $false)
        foreach ($rule in @($acl.GetAccessRules($true, $false, [System.Security.Principal.SecurityIdentifier]))) {
            $acl.RemoveAccessRuleSpecific($rule)
        }
        $inherit = [System.Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
        foreach ($entry in @(
            @{ Sid = $owner; Rights = 'FullControl' },
            @{ Sid = [System.Security.Principal.SecurityIdentifier]::new('S-1-5-18'); Rights = 'FullControl' },
            @{ Sid = $virtualSid; Rights = 'Modify' }
        )) {
            $acl.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new(
                $entry.Sid, [System.Security.AccessControl.FileSystemRights]$entry.Rights, $inherit,
                [System.Security.AccessControl.PropagationFlags]::None, [System.Security.AccessControl.AccessControlType]::Allow))
        }
        Set-Acl -LiteralPath $StorageDrive -AclObject $acl
        # Independently enroll this exact NTFS volume in the administrator
        # policy. The authority can mutate the volume, not the policy.
        $policyFixture = Join-Path (Get-Location).Path 'native/authority-service/target/debug/examples/managed_policy_fixture.exe'
        $policyImage = Join-Path $stage 'storage-policy-image'
        $policySource = Join-Path $stage 'policy-source'
        $policyWitness = Join-Path $stage 'policy-witness'
        $policyRevoked = Join-Path $stage 'policy-revoked'
        foreach ($directory in @($policyImage, $policySource, $policyWitness, $policyRevoked)) {
            New-Item -ItemType Directory -Path $directory -ErrorAction Stop | Out-Null
            Set-RestrictedAcl $directory $true $virtualSid
        }
        & $policyFixture 1 $policyImage $StorageGuid
        if ($LASTEXITCODE -ne 0) { throw 'E_SCM_STORAGE_POLICY_FIXTURE' }
        & $policyFixture 8 $policyRevoked $StorageGuid
        if ($LASTEXITCODE -ne 0) { throw 'E_SCM_STORAGE_REVOKED_FIXTURE' }
        $revokedImage = Join-Path $policyRevoked 'policy.sqlite3'
        $policyDb = Join-Path $policySource 'policy.sqlite3'
        $policyAnchor = Join-Path $policyWitness 'policy-anchor'
        $policyTransition = Join-Path $policySource 'policy-transition'
        Copy-Item -LiteralPath (Join-Path $policyImage 'policy.sqlite3') -Destination $policyDb
        Copy-Item -LiteralPath (Join-Path $policyImage 'policy-anchor') -Destination $policyAnchor
        [IO.File]::WriteAllBytes($policyTransition, [byte[]]@())
        foreach ($file in @($policyDb, $policyAnchor, $policyTransition, $revokedImage)) {
            Set-RestrictedAcl $file $false $virtualSid
        }
        foreach ($entry in @($stage, $authorityRead, $policySource, $policyWitness, $policyDb, $policyAnchor, $policyTransition, $policyRevoked, $revokedImage)) {
            $policyAcl = Get-Acl -LiteralPath $entry
            $policyAcl.SetOwner($owner)
            Set-Acl -LiteralPath $entry -AclObject $policyAcl
        }
        foreach ($pair in @(@{Source=(Join-Path $policyImage 'policy.sqlite3');Destination=$policyDb},
                             @{Source=(Join-Path $policyImage 'policy-anchor');Destination=$policyAnchor})) {
            if ((Get-FileHash -LiteralPath $pair.Source).Hash -ne (Get-FileHash -LiteralPath $pair.Destination).Hash) {
                throw 'E_SCM_STORAGE_POLICY_IMAGE'
            }
        }
        $manifest = Join-Path $sdk 'scm-storage-input.txt'
        [IO.File]::WriteAllLines($manifest, [string[]]@($StorageDrive, $StorageGuid, $virtualSid.Value, $owner.Value), [Text.UTF8Encoding]::new($false))
        foreach ($stateName in @('sdk-mutation-state', 'sdk-cancel-state')) {
            $stateDir = Join-Path $stage $stateName
            New-Item -ItemType Directory -Path $stateDir -ErrorAction Stop | Out-Null
            Set-DualRoleAcl $stateDir $true $virtualSid $issuerSid $modify
        }
    }
    $support = Join-Path $sdk 'test/security/support'
    New-Item -ItemType Directory -Path $support -Force -ErrorAction Stop | Out-Null
    $supportFiles = @('t011-issued-sdk-native-read.mjs', 't011-windows-scm-sdk-client.mjs')
    if ($storageOnly) { $supportFiles += 't011-issued-sdk-native-mutations.mjs' }
    if ($managedHost) { $supportFiles += @('t011-official-tunnel-read.mjs','t011-pinned-mcp-https.mjs','t011-windows-scm-managed-client.mjs') }
    foreach ($name in $supportFiles) {
        $source = Join-Path (Get-Location).Path ('test/security/support/' + $name)
        $destination = Join-Path $support $name
        Copy-Item -LiteralPath $source -Destination $destination -ErrorAction Stop
        if ((Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash -ne (Get-FileHash -LiteralPath $destination -Algorithm SHA256).Hash) { throw 'E_SCM_SDK_SCRIPT_PROVENANCE' }
    }
    $trustedOwners = @('S-1-5-18', 'S-1-5-32-544', [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value)
    Assert-DualRoleAcl $sdk $virtualSid $issuerSid $rx $true $trustedOwners
    foreach ($entry in @(Get-ChildItem -LiteralPath $sdk -Recurse -Force -ErrorAction Stop)) {
        if ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'E_SCM_SDK_STAGE_REPARSE' }
        Assert-DualRoleAcl $entry.FullName $virtualSid $issuerSid $rx $false $trustedOwners
    }
    if ($managedHost) {
        # The witness is separately protected; the service never creates
        # policy or updates its own authorization.
        $policyFixture = Join-Path (Get-Location).Path 'native/authority-service/target/debug/examples/managed_policy_fixture.exe'
        $policySource = Join-Path $stage 'policy-source'
        $policyWitness = Join-Path $stage 'policy-witness'
        $policyOld = Join-Path $stage 'policy-old'
        $policyCurrent = Join-Path $stage 'policy-current'
        $policyRevoked = Join-Path $stage 'policy-revoked'
        foreach ($directory in @($policySource, $policyWitness, $policyOld, $policyCurrent, $policyRevoked)) {
            New-Item -ItemType Directory -Path $directory -ErrorAction Stop | Out-Null
            Set-RestrictedAcl $directory $true $virtualSid
        }
        & $policyFixture 6 $policyOld $authorityRead
        if ($LASTEXITCODE -ne 0) { throw 'E_SCM_POLICY_OLD_FIXTURE' }
        & $policyFixture 7 $policyCurrent $authorityRead
        if ($LASTEXITCODE -ne 0) { throw 'E_SCM_POLICY_CURRENT_FIXTURE' }
        & $policyFixture 8 $policyRevoked $authorityRead
        if ($LASTEXITCODE -ne 0) { throw 'E_SCM_POLICY_REVOKED_FIXTURE' }
        $revokedImage = Join-Path $policyRevoked 'policy.sqlite3'
        $policyTransition = Join-Path $policySource 'policy-transition'
        [IO.File]::WriteAllBytes($policyTransition, [byte[]]@())
        $policyDb = Join-Path $policySource 'policy.sqlite3'
        $policyAnchor = Join-Path $policyWitness 'policy-anchor'
        Copy-Item -LiteralPath (Join-Path $policyOld 'policy.sqlite3') -Destination $policyDb
        Copy-Item -LiteralPath (Join-Path $policyCurrent 'policy-anchor') -Destination $policyAnchor
        foreach ($file in @($policyDb, $policyAnchor, $policyTransition, $revokedImage)) { Set-RestrictedAcl $file $false $virtualSid }
        $adminOwner = [System.Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
        foreach ($entry in @($stage, $authorityRead, $sentinel, $policySource, $policyWitness, $policyDb, $policyAnchor, $policyTransition, $policyRevoked, $revokedImage)) {
            $policyAcl = Get-Acl -LiteralPath $entry
            $policyAcl.SetOwner($adminOwner)
            Set-Acl -LiteralPath $entry -AclObject $policyAcl
        }
        $admissionCommand = '"' + $proofBinary + '" --authority-policy-admission-proof'
        & $sc config $serviceName 'binPath=' $admissionCommand | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'E_SCM_POLICY_IMAGE' }
        # A separately held current witness must reject a valid old image.
        foreach ($expectedAdmission in @(73, 72)) {
            if ($expectedAdmission -eq 72) {
                [IO.File]::WriteAllBytes($policyDb, [IO.File]::ReadAllBytes((Join-Path $policyCurrent 'policy.sqlite3')))
            }
            & $sc start $serviceName | Out-Null
            if ($LASTEXITCODE -ne 0) { throw 'E_SCM_POLICY_START' }
            $policyController = Get-Service -Name $serviceName -ErrorAction Stop
            $policyController.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Stopped, [timespan]::FromSeconds(15))
            $policyController.Dispose()
            $policyStatus = Get-CimInstance Win32_Service -Filter "Name='$serviceName'"
            if ($null -eq $policyStatus -or $policyStatus.State -ne 'Stopped' -or
                $policyStatus.ExitCode -ne 1066 -or $policyStatus.ServiceSpecificExitCode -ne $expectedAdmission -or $policyStatus.ProcessId -ne 0) {
                throw "E_SCM_POLICY_ADMISSION_EXPECTED_$expectedAdmission"
            }
        }
        Write-Output 'T011_WINDOWS_MANAGED_POLICY_ROLLBACK_DENIED_NONRELEASE'
    }
    # All three distinct experiments are mandatory.
    $scenarios = if ($storageOnly) { @('sdk-mutation', 'sdk-cancel') } elseif ($managedHost) { @('managed-read') } else { @('observer', 'resume', 'sdk-read') }
    foreach ($scenario in $scenarios) {
    $issuerCommand = '"' + $proofBinary + '" --issuer-' + $scenario + '-proof'
    $observerCommand = '"' + $proofBinary + '" --authority-' + $scenario + '-proof'
    $expectedObserver = switch ($scenario) { 'observer' { 8 } 'resume' { 12 } 'sdk-read' { 16 } }
    $expectedIssuer = switch ($scenario) { 'observer' { 10 } 'resume' { 14 } 'sdk-read' { 18 } }
    if ($managedHost) { $expectedObserver = 70; $expectedIssuer = 71 }
    if ($storageOnly) {
        $expectedObserver = switch ($scenario) { 'sdk-mutation' { 60 } 'sdk-cancel' { 62 } }
        $expectedIssuer = switch ($scenario) { 'sdk-mutation' { 61 } 'sdk-cancel' { 63 } }
    }
    $recordName = if ($scenario -eq 'observer') { 'issued-process.txt' } else { $scenario + '-issued-process.txt' }
    $jobRecordName = if ($scenario -eq 'observer') { 'job-issued-process.txt' } else { $scenario + '-job-issued-process.txt' }
    & $sc config $issuerName 'binPath=' $issuerCommand | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'E_SCM_ISSUER_IMAGE_CONFIGURATION_FAILED' }
    & $sc config $serviceName 'binPath=' $observerCommand | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'E_SCM_OBSERVER_IMAGE_CONFIGURATION_FAILED' }
    $issuerConfig = Get-CimInstance Win32_Service -Filter "Name='$issuerName'"
    $observerConfig = Get-CimInstance Win32_Service -Filter "Name='$serviceName'"
    if ($null -eq $issuerConfig -or $issuerConfig.StartName -ne $issuerAccount -or
        $issuerConfig.PathName -ne $issuerCommand -or $issuerConfig.StartMode -ne 'Manual' -or
        $issuerConfig.ServiceType -ne 'Own Process' -or
        $null -eq $observerConfig -or $observerConfig.StartName -ne $virtualAccount -or
        $observerConfig.PathName -ne $observerCommand) {
        throw 'E_SCM_DISTINCT_FIXTURE_CONFIG_MISMATCH'
    }
    & $sc start $issuerName | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'E_SCM_ISSUER_START_FAILED' }
    $issuerController = Get-Service -Name $issuerName -ErrorAction Stop
    $issuerController.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Running, [timespan]::FromSeconds(15))
    $record = Join-Path $handoff $recordName
    $recordItem = Get-Item -LiteralPath $record -ErrorAction Stop
    if ($recordItem.PSIsContainer -or ($recordItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        $recordItem.Length -gt 128 -or (Get-Acl -LiteralPath $record).GetOwner([System.Security.Principal.SecurityIdentifier]).Value -ne $issuerSid.Value) {
        throw 'E_SCM_HANDOFF_RECORD_CUSTODY'
    }
    Assert-DualRoleAcl $record $virtualSid $issuerSid $modify $false
    & $sc start $serviceName | Out-Null
    if ($managedHost) {
        if ($LASTEXITCODE -ne 0) { throw 'E_SCM_MANAGED_AUTHORITY_START' }
        Wait-ManagedSdkReady $sdkManagedState $issuerSid $virtualSid $modify
        foreach ($file in @($policyDb, $policyAnchor, $policyTransition)) {
            $writeDenied = $false
            try {
                $writer = [IO.File]::Open($file, [IO.FileMode]::Open, [IO.FileAccess]::Write, [IO.FileShare]::ReadWrite)
                $writer.Dispose()
            } catch [IO.IOException] {
                if (($_.Exception.HResult -band 0xffff) -ne 32) { throw }
                $writeDenied = $true
            }
            if (-not $writeDenied) { throw 'E_SCM_POLICY_WRITE_SHARING_ADMITTED' }
        }
        $publicationDenied = @(& $proofBinary --publish-managed-revocation 2>&1 | ForEach-Object { "$_" })
        if ($LASTEXITCODE -ne 1 -or 'E_SCM_POLICY_PUBLICATION_DENIED' -notin $publicationDenied -or
            (Get-Item -LiteralPath $policyTransition).Length -ne 0) {
            throw 'E_SCM_POLICY_PUBLICATION_NOT_BLOCKED'
        }
        & $sc start $hostName | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'E_SCM_HOST_START' }
        $hostController = Get-Service -Name $hostName
        $hostController.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Running, [timespan]::FromSeconds(15))
        $hostController.Dispose()
        $hostStatus = Get-CimInstance Win32_Service -Filter "Name='$hostName'"
        if ($hostStatus.State -ne 'Running' -or $hostStatus.ProcessId -eq 0) { throw 'E_SCM_HOST_NOT_RUNNING' }
    }
    $controller = Get-Service -Name $serviceName -ErrorAction Stop
    $controller.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Stopped, [timespan]::FromSeconds($(if ($managedHost) { 65 } else { 15 })))
    $observerState = Get-CimInstance Win32_Service -Filter "Name='$serviceName'"
    if ($null -eq $observerState -or $observerState.State -ne 'Stopped' -or
        $observerState.ExitCode -ne 1066 -or $observerState.ServiceSpecificExitCode -ne $expectedObserver -or
        $observerState.ProcessId -ne 0) {
        # SCM is the transport for fixed proof failures; service stderr is
        # not available to this hosted controller. Never echo arbitrary values.
        if ($null -ne $observerState -and $observerState.State -eq 'Stopped' -and $observerState.ExitCode -eq 1066 -and
            ($observerState.ServiceSpecificExitCode -eq 9 -or $observerState.ServiceSpecificExitCode -in (20..39) -or $observerState.ServiceSpecificExitCode -in (50..57) -or $observerState.ServiceSpecificExitCode -in @(64,65))) {
            Write-Output ('E_SCM_OBSERVER_PHASE_' + $observerState.ServiceSpecificExitCode)
        }
        try {
            $issuerFailure = Get-CimInstance Win32_Service -Filter "Name='$issuerName'" -ErrorAction Stop
            if ($null -ne $issuerFailure -and $issuerFailure.State -eq 'Stopped' -and $issuerFailure.ExitCode -eq 1066 -and
                ($issuerFailure.ServiceSpecificExitCode -eq 11 -or $issuerFailure.ServiceSpecificExitCode -in (40..48) -or $issuerFailure.ServiceSpecificExitCode -eq 66)) {
                Write-Output ('E_SCM_ISSUER_PHASE_' + $issuerFailure.ServiceSpecificExitCode)
            }
        } catch { Write-Warning 'E_SCM_ISSUER_PHASE_UNAVAILABLE' }
        throw 'E_SCM_DISTINCT_OBSERVER_PROOF_FAILED'
    }

    # The observer retained the issuer's actual process object through its
    # voluntary exit; issuing a STOP here would mask an incomplete handoff.
    $issuerController.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Stopped, [timespan]::FromSeconds(15))
    $issuerState = Get-CimInstance Win32_Service -Filter "Name='$issuerName'"
    if ($null -eq $issuerState -or $issuerState.State -ne 'Stopped' -or
        $issuerState.ExitCode -ne 1066 -or $issuerState.ServiceSpecificExitCode -ne $expectedIssuer -or
        $issuerState.ProcessId -ne 0) { throw 'E_SCM_ISSUER_CLEANUP_FAILED' }
    $jobRecord = Join-Path $handoff $jobRecordName
    $jobRecordItem = Get-Item -LiteralPath $jobRecord -ErrorAction Stop
    if ($jobRecordItem.PSIsContainer -or ($jobRecordItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        $jobRecordItem.Length -gt 128 -or (Get-Acl -LiteralPath $jobRecord).GetOwner([System.Security.Principal.SecurityIdentifier]).Value -ne $issuerSid.Value) {
        throw 'E_SCM_JOB_HANDOFF_RECORD_CUSTODY'
    }
    Assert-DualRoleAcl $jobRecord $virtualSid $issuerSid $modify $false
    if ($managedHost) {
        & $sc stop $hostName | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'E_SCM_HOST_STOP' }
        $hostController = Get-Service -Name $hostName
        $hostController.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Stopped, [timespan]::FromSeconds(15))
        $hostController.Dispose()
        $hostStatus = Get-CimInstance Win32_Service -Filter "Name='$hostName'"
        if ($hostStatus.State -ne 'Stopped' -or $hostStatus.ProcessId -ne 0 -or $hostStatus.ExitCode -ne 1066 -or $hostStatus.ServiceSpecificExitCode -ne 68) { throw 'E_SCM_HOST_TERMINAL' }
        Assert-ScmDacl (Get-ScmDescriptor $hostName)
    }
    if ((Get-ScmDescriptor) -ne $baselineDescriptor) { throw 'E_SCM_PROOF_SERVICE_DACL_CHANGED' }
    Assert-ScmDacl (Get-ScmDescriptor $issuerName)
    }
    if ($storageOnly) {
        $final = Join-Path $StorageDrive 'final.txt'
        if ([IO.File]::ReadAllText($final) -cne 'REWRITE-LOST' -or
            (Test-Path -LiteralPath (Join-Path $StorageDrive 'cancelled.txt')) -or
            (Test-Path -LiteralPath (Join-Path $StorageDrive '.jdc-stage')) -or
            (Test-Path -LiteralPath (Join-Path $StorageDrive 'ungranted.txt'))) {
            throw 'E_SCM_STORAGE_TERMINAL_BYTES'
        }
        & $proofBinary --publish-managed-revocation
        if ($LASTEXITCODE -ne 0 -or (Get-Item -LiteralPath $policyTransition).Length -ne 0 -or
            (Get-FileHash -LiteralPath $policyDb).Hash -ne (Get-FileHash -LiteralPath $revokedImage).Hash -or
            (Get-FileHash -LiteralPath $policyAnchor).Hash -ne (Get-FileHash -LiteralPath (Join-Path $policyRevoked 'policy-anchor')).Hash) {
            throw 'E_SCM_STORAGE_REVOCATION_PUBLICATION'
        }
        $revokedCommand = '"' + $proofBinary + '" --authority-storage-policy-revoked-proof'
        & $sc config $serviceName 'binPath=' $revokedCommand | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'E_SCM_STORAGE_REVOCATION_IMAGE' }
        & $sc start $serviceName | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'E_SCM_STORAGE_REVOCATION_START' }
        $revokedController = Get-Service -Name $serviceName -ErrorAction Stop
        $revokedController.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Stopped, [timespan]::FromSeconds(15))
        $revokedController.Dispose()
        $revokedStatus = Get-CimInstance Win32_Service -Filter "Name='$serviceName'"
        if ($null -eq $revokedStatus -or $revokedStatus.State -ne 'Stopped' -or
            $revokedStatus.ExitCode -ne 1066 -or $revokedStatus.ServiceSpecificExitCode -ne 74 -or $revokedStatus.ProcessId -ne 0) {
            throw 'E_SCM_STORAGE_REVOCATION_DENIAL'
        }
        Write-Output 'T011_WINDOWS_REVOKED_MUTATION_ADMISSION_DENIED_NONRELEASE'
    }
    if ($managedHost) {
        # After the accepted operation and all service exits, publish the
        # explicit deny-all generation using the native administrator entry.
        & $proofBinary --publish-managed-revocation
        if ($LASTEXITCODE -ne 0 -or (Get-Item -LiteralPath $policyTransition).Length -ne 0 -or
            (Get-FileHash -LiteralPath $policyDb).Hash -ne (Get-FileHash -LiteralPath $revokedImage).Hash -or
            (Get-FileHash -LiteralPath $policyAnchor).Hash -ne (Get-FileHash -LiteralPath (Join-Path $policyRevoked 'policy-anchor')).Hash) {
            throw 'E_SCM_POLICY_PUBLICATION_FAILED'
        }
        & $sc config $serviceName 'binPath=' $admissionCommand | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'E_SCM_POLICY_REVOCATION_IMAGE' }
        & $sc start $serviceName | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'E_SCM_POLICY_REVOCATION_START' }
        $policyController = Get-Service -Name $serviceName -ErrorAction Stop
        $policyController.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Stopped, [timespan]::FromSeconds(15))
        $policyController.Dispose()
        $policyStatus = Get-CimInstance Win32_Service -Filter "Name='$serviceName'"
        if ($null -eq $policyStatus -or $policyStatus.State -ne 'Stopped' -or
            $policyStatus.ExitCode -ne 1066 -or $policyStatus.ServiceSpecificExitCode -ne 73 -or $policyStatus.ProcessId -ne 0) {
            throw 'E_SCM_POLICY_REVOCATION_NOT_ENFORCED'
        }
        Write-Output 'T011_WINDOWS_ADMIN_PUBLICATION_REVOKES_RESTARTED_BROKER_NONRELEASE'
    }
    & $sc config $serviceName 'binPath=' $binary | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'E_SCM_ORIGINAL_IMAGE_RESTORE_FAILED' }
}
catch {
    $primaryFailure = $_
}
finally {
    $cleanupFailure = $false
    $hostStopped = $true
    if ($hostCreated) {
        try {
            $hostController = Get-Service -Name $hostName
            if ($hostController.Status -ne 'Stopped') {
                & $sc stop $hostName | Out-Null
                $hostController.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Stopped, [timespan]::FromSeconds(20))
            }
            $hostController.Dispose()
            $hostStatus = Get-CimInstance Win32_Service -Filter "Name='$hostName'"
            if ($null -eq $hostStatus -or $hostStatus.State -ne 'Stopped' -or $hostStatus.ProcessId -ne 0) { throw 'E_SCM_HOST_CLEANUP' }
            & $sc delete $hostName | Out-Null
            if ($LASTEXITCODE -ne 0) { throw 'E_SCM_HOST_CLEANUP' }
        } catch { $hostStopped = $false; $cleanupFailure = $true }
    }
    if ($hostStageCreated -and $hostStopped) {
        try { Remove-Item -LiteralPath $hostStage -Recurse -Force } catch { $cleanupFailure = $true }
    }
    $issuerStopped = $true
    if ($issuerCreated) {
        try {
            $issuerController = Get-Service -Name $issuerName -ErrorAction Stop
            if ($issuerController.Status -ne [System.ServiceProcess.ServiceControllerStatus]::Stopped) {
                & $sc stop $issuerName | Out-Null
                $issuerController.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Stopped, [timespan]::FromSeconds(60))
            }
            $issuerState = Get-CimInstance Win32_Service -Filter "Name='$issuerName'"
            if ($null -eq $issuerState -or $issuerState.State -ne 'Stopped' -or $issuerState.ProcessId -ne 0) {
                throw 'E_SCM_ISSUER_CLEANUP_FAILED'
            }
            $issuerController.Dispose()
            & $sc delete $issuerName | Out-Null
            if ($LASTEXITCODE -ne 0) { throw 'E_SCM_ISSUER_CLEANUP_FAILED' }
        }
        catch { $issuerStopped = $false; $cleanupFailure = $true }
    }
    $authorityStopped = $true
    if ($created) {
        try {
            $controller = Get-Service -Name $serviceName -ErrorAction Stop
            $controller.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Stopped, [timespan]::FromSeconds(15))
            $state = Get-CimInstance Win32_Service -Filter "Name='$serviceName'"
            if ($null -eq $state -or $state.State -ne 'Stopped' -or $state.ProcessId -ne 0) {
                throw 'E_SCM_AUTHORITY_CLEANUP_FAILED'
            }
            $controller.Dispose()
            & $sc delete $serviceName | Out-Null
            if ($LASTEXITCODE -ne 0) { throw 'E_SCM_AUTHORITY_CLEANUP_FAILED' }
        }
        catch { $authorityStopped = $false; $cleanupFailure = $true }
    }
    if ($issuerStopped -and $authorityStopped -and (Test-Path -LiteralPath $stage)) {
        try { Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction Stop }
        catch { $cleanupFailure = $true }
    }
    if ($createdAttacker) {
        try { Remove-LocalUser -Name $attackerName -ErrorAction Stop }
        catch { $cleanupFailure = $true }
    }
    if ($cleanupFailure) {
        if ($null -eq $primaryFailure) { throw 'E_SCM_EPHEMERAL_CLEANUP_FAILED' }
        Write-Warning 'E_SCM_EPHEMERAL_CLEANUP_FAILED'
    }
}
if ($null -ne $primaryFailure) { throw $primaryFailure }
if ($storageOnly) {
    Write-Output 'T011_WINDOWS_SCM_ADMITTED_SDK_MUTATIONS_PASS_NONRELEASE'
    Write-Output 'T011_WINDOWS_SCM_ADMITTED_SDK_CANCEL_REPLAY_PASS_NONRELEASE'
    return
}
if ($managedHost) {
    Write-Output 'T011_WINDOWS_MANAGED_POLICY_ROOT_BOUND_NONRELEASE'
    Write-Output 'T011_WINDOWS_MANAGED_POLICY_LEASE_PASS_NONRELEASE'
    Write-Output 'T011_WINDOWS_SCM_OFFICIAL_HOST_TO_ISSUED_NATIVE_READ_PASS_NONRELEASE'
    return
}
Write-Output 'T011_WINDOWS_SCM_DISTINCT_PRINCIPAL_PIN_PASS_NONRELEASE'
Write-Output 'T011_WINDOWS_SCM_JOB_HANDOFF_PASS_NONRELEASE'
Write-Output 'T011_WINDOWS_SCM_AUTHENTICATED_HANDOFF_PASS_NONRELEASE'
Write-Output 'T011_WINDOWS_SCM_PRIMARY_THREAD_PIN_PASS_NONRELEASE'
Write-Output 'T011_WINDOWS_SCM_CONTROLLED_RESUME_PASS_NONRELEASE'
Write-Output 'T011_WINDOWS_SCM_REAL_JDC_MANAGED_READ_PASS_NONRELEASE'
