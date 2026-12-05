# Disposable GitHub-hosted Windows installer acceptance with an isolated HKCU.
# Uses supported Windows LocalAccounts and Start-Process -Credential APIs.
# Not a product installer or a script to run on an installed workstation.
[CmdletBinding()]
param(
  [Parameter(Mandatory)][string]$InstallerPath,
  [Parameter(Mandatory)][string]$SourceCommit,
  [Parameter(Mandatory)][string]$Version,
  [Parameter(Mandatory)][string]$ProtectedInstallerPath,
  [Parameter(Mandatory)][ValidatePattern('^[0-9A-Fa-f]{64}$')][string]$InteractionWorkerSha256
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -cne 'true' -or $env:RUNNER_OS -cne 'Windows' -or
    $env:RUNNER_ENVIRONMENT -cne 'github-hosted' -or
    $env:GITHUB_REPOSITORY -cne 'roymejia2217/RDesktopCommander') {
  throw 'E_INSTALLER_EPHEMERAL_WINDOWS_RUNNER_REQUIRED'
}
if ($SourceCommit -notmatch '^[0-9a-f]{40}$' -or $Version -notmatch '^\d+\.\d+\.\d+$' -or
    !(Test-Path -LiteralPath $InstallerPath -PathType Leaf) -or
    !(Test-Path -LiteralPath $ProtectedInstallerPath -PathType Leaf)) {
  throw 'E_INSTALLER_UNVERIFIED_SOURCE'
}
Import-Module Microsoft.PowerShell.LocalAccounts -ErrorAction Stop
$runnerIdentity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
if (![Security.Principal.WindowsPrincipal]::new($runnerIdentity).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)) {
  throw 'E_INSTALLER_HOST_FIREWALL_OBSERVER_NOT_ADMINISTRATOR'
}
. (Join-Path $PSScriptRoot 'windows-installer-firewall-snapshot.ps1')
# The protected installer currently has no authorization to register a live
# service or provision a product account. Observe these machine-wide resources
# independently of the restricted child, including refusal and removal paths.
# Keep the inventory in memory: never emit account names, SIDs, task XML or paths.
function Get-ProtectedLifecycleSnapshot {
  $productPattern = 'RDesktopCommander|Desktop.?Commander|RDC-410-|RDCOperator|JDC'
  $accounts = @(Get-LocalUser -ErrorAction Stop | Sort-Object SID |
    ForEach-Object { [ordered]@{ Sid=$_.SID.Value; Name=$_.Name; Enabled=$_.Enabled } })
  $groups = @(Get-LocalGroup -ErrorAction Stop | Sort-Object SID | ForEach-Object {
    $group = $_
    $members = @(Get-LocalGroupMember -SID $group.SID -ErrorAction Stop |
      ForEach-Object { $_.SID.Value } | Sort-Object)
    [ordered]@{ Sid=$group.SID.Value; Name=$group.Name; Members=$members }
  })
  $profiles = @(Get-CimInstance Win32_UserProfile -ErrorAction Stop | Sort-Object SID |
    ForEach-Object { [ordered]@{ Sid=$_.SID; Path=$_.LocalPath } })
  $services = @(Get-CimInstance Win32_Service -ErrorAction Stop |
    Where-Object { $_.Name -match $productPattern -or $_.PathName -match $productPattern } |
    Sort-Object Name | ForEach-Object {
      [ordered]@{ Name=$_.Name; Image=$_.PathName; Account=$_.StartName; Mode=$_.StartMode;
        State=$_.State; Pid=$_.ProcessId }
    })
  $tasks = @(Get-ScheduledTask -ErrorAction Stop | Where-Object {
    $_.TaskName -match $productPattern -or $_.TaskPath -match $productPattern -or
      @($_.Actions | Where-Object {
        $execute = $_.PSObject.Properties['Execute']
        $arguments = $_.PSObject.Properties['Arguments']
        ($null -ne $execute -and $execute.Value -match $productPattern) -or
          ($null -ne $arguments -and $arguments.Value -match $productPattern)
      }).Count -gt 0
  } | Sort-Object TaskPath,TaskName | ForEach-Object {
    [ordered]@{ Path=$_.TaskPath; Name=$_.TaskName;
      Definition=(Export-ScheduledTask -TaskName $_.TaskName -TaskPath $_.TaskPath -ErrorAction Stop) }
  })
  $processes = @(Get-CimInstance Win32_Process -ErrorAction Stop |
    Where-Object { $_.ExecutablePath -and $_.ExecutablePath.StartsWith(
      $protectedRoot + '\', [StringComparison]::OrdinalIgnoreCase) } |
    Sort-Object ProcessId | ForEach-Object {
      [ordered]@{ Pid=$_.ProcessId; Image=$_.ExecutablePath; Created=[string]$_.CreationDate }
    })
  return [ordered]@{
    Accounts=(ConvertTo-Json -InputObject $accounts -Depth 5 -Compress)
    Groups=(ConvertTo-Json -InputObject $groups -Depth 5 -Compress)
    Profiles=(ConvertTo-Json -InputObject $profiles -Depth 5 -Compress)
    Services=(ConvertTo-Json -InputObject $services -Depth 5 -Compress)
    Tasks=(ConvertTo-Json -InputObject $tasks -Depth 5 -Compress)
    Processes=(ConvertTo-Json -InputObject $processes -Depth 5 -Compress)
  }
}
function Assert-ProtectedLifecycleUnchanged($Before, [string]$Phase) {
  $current = Get-ProtectedLifecycleSnapshot
  foreach ($kind in @('Accounts','Groups','Profiles','Services','Tasks','Processes')) {
    if (!$Before.Contains($kind) -or !$current.Contains($kind) -or
        $Before[$kind] -cne $current[$kind]) {
      throw ('E_PROTECTED_INSTALL_LIFECYCLE_' + $Phase + '_' + $kind.ToUpperInvariant())
    }
  }
}
function Write-SanitizedChildEvidence {
  param([Parameter(Mandatory)][string]$ErrorPath)
  $diagnostics = @(Get-Content -LiteralPath $ErrorPath -ErrorAction SilentlyContinue)
  $phase = @($diagnostics | Where-Object {
    $_ -cmatch '^E_INSTALLER_ACCEPTANCE_PHASE_(PROFILE|BASELINE|BASELINE_REGISTRY_TESTS|BASELINE_REGISTRY_STARTUP|BASELINE_STARTUP_FILES|BASELINE_ENVIRONMENT|BASELINE_FIREWALL|BASELINE_TASKS|BASELINE_SERVICES|BASELINE_SENTINEL|INSTALL|INSTALLED_ASSERTIONS|UNINSTALL|UNINSTALLED_ASSERTIONS)$'
  } | Select-Object -Last 1)
  if ($phase.Count -eq 1) {
    Write-Output $phase[0]
  } else {
    Write-Output 'E_INSTALLER_ACCEPTANCE_PHASE_UNOBSERVED'
  }
  # The Inno CLI publishes documented numeric exit codes; never print its
  # free-form installer log, which may contain private paths or filenames.
  $innoCode = @($diagnostics | Where-Object {
    $_ -cmatch '^E_INSTALLER_INNO_EXIT_CODE_-?[1-9][0-9]{0,9}$'
  } | Select-Object -Last 1)
  if ($innoCode.Count -eq 1) { Write-Output $innoCode[0] }
  # Fixed child cleanup evidence only; never echo arbitrary exception text.
  foreach ($code in @('E_PROTECTED_MUTATION_CLEANUP_AFTER_PRIMARY_FAILURE',
      'E_PROTECTED_CALIBRATION_CLEANUP_AFTER_PRIMARY_FAILURE')) {
    if ($diagnostics -ccontains $code) { Write-Output $code }
  }
  $privateEvidence = $diagnostics -join [char]10
  if ($privateEvidence.Contains('Windows startup registry drift during installer acceptance')) {
    Write-Output 'E_INSTALLER_STARTUP_REGISTRY_DRIFT'
    foreach ($summary in [regex]::Matches($privateEvidence,
      'presenceChanged=(?:true|false);added=[0-9]+;removed=[0-9]+;typeChanged=[0-9]+;dataChanged=[0-9]+')) {
      Write-Output $summary.Value
    }
  }
}
$node = (Get-Command node.exe -ErrorAction Stop).Source
$pwsh = (Get-Command pwsh.exe -ErrorAction Stop).Source
$sourceRoot = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
$runId = [guid]::NewGuid().ToString('N')
$accountName = 'jdcinst-' + $runId.Substring(0,8)
$stage = Join-Path $env:ProgramData ('JDC-Isolated-Installer-' + $runId)
$stdout = Join-Path $env:RUNNER_TEMP ('JDC-' + $runId + '.out')
$stderr = Join-Path $env:RUNNER_TEMP ('JDC-' + $runId + '.err')
$createdAccount = $null
$child = $null
$signalEvent = $null
$resumeEvent = $null
$primaryFailure = $null
$cleanupFailures = [System.Collections.Generic.List[string]]::new()
$installerHash = (Get-FileHash -LiteralPath $InstallerPath -Algorithm SHA256).Hash
try {
  if (Get-LocalUser -Name $accountName -ErrorAction SilentlyContinue) {
    throw 'E_INSTALLER_EXISTING_TEST_ACCOUNT'
  }
  if (Test-Path -LiteralPath $stage) { throw 'E_INSTALLER_TEST_STAGE_EXISTS' }
  $password = 'Aa1!' + [Convert]::ToBase64String(
    [Security.Cryptography.RandomNumberGenerator]::GetBytes(32))
  $securePassword = ConvertTo-SecureString $password -AsPlainText -Force
  $createdAccount = New-LocalUser -Name $accountName -Password $securePassword `
    -PasswordNeverExpires -UserMayNotChangePassword -Description 'Disposable JDC installer CI'
  $credential = [pscredential]::new("$env:COMPUTERNAME\$accountName", $securePassword)
  $sid = $createdAccount.SID
  $adminSid = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
  if ($sid.Value -eq 'S-1-5-18' -or
      (@(Get-LocalGroupMember -SID $adminSid -ErrorAction Stop).SID.Value) -contains $sid.Value) {
    throw 'E_INSTALLER_TEST_USER_IS_ADMINISTRATOR'
  }
  # Separate ACLs are critical: the child can signal a checkpoint but
  # cannot signal its own authorization to proceed. Only the host can resume.
  $hostRights = [Security.AccessControl.EventWaitHandleRights]::Synchronize -bor
    [Security.AccessControl.EventWaitHandleRights]::Modify
  function New-BoundEvent([string]$name,
                          [Security.AccessControl.EventWaitHandleRights]$childRights) {
    $acl = [Security.AccessControl.EventWaitHandleSecurity]::new()
    $acl.AddAccessRule([Security.AccessControl.EventWaitHandleAccessRule]::new(
      $runnerIdentity.User, $hostRights, [Security.AccessControl.AccessControlType]::Allow))
    $acl.AddAccessRule([Security.AccessControl.EventWaitHandleAccessRule]::new(
      $sid, $childRights, [Security.AccessControl.AccessControlType]::Allow))
    $wasCreated = $false
    $handle = [System.Threading.EventWaitHandleAcl]::Create(
      $false, [System.Threading.EventResetMode]::AutoReset, $name,
      [ref]$wasCreated, $acl)
    if (!$wasCreated) {
      $handle.Dispose()
      throw 'E_INSTALLER_FIREWALL_EVENT_NAME_COLLISION'
    }
    return $handle
  }
  $signalName = 'Local\JDC-Installer-' + $runId + '-Signal'
  $resumeName = 'Local\JDC-Installer-' + $runId + '-Resume'
  $signalEvent = New-BoundEvent $signalName ([Security.AccessControl.EventWaitHandleRights]::Modify)
  $resumeEvent = New-BoundEvent $resumeName ([Security.AccessControl.EventWaitHandleRights]::Synchronize)
  New-Item -Path $stage -ItemType Directory -ErrorAction Stop | Out-Null
  $acl = Get-Acl -LiteralPath $stage
  $acl.SetAccessRuleProtection($true, $false)
  foreach ($trustee in @($acl.Access | ForEach-Object { $_.IdentityReference } |
      Select-Object -Unique)) { $acl.PurgeAccessRules($trustee) }
  $inherit = [Security.AccessControl.InheritanceFlags]::ContainerInherit -bor
    [Security.AccessControl.InheritanceFlags]::ObjectInherit
  foreach ($grant in @(
    @{Sid=$adminSid; Rights='FullControl'},
    @{Sid=[Security.Principal.SecurityIdentifier]::new('S-1-5-18'); Rights='FullControl'},
    @{Sid=$sid; Rights='ReadAndExecute'}
  )) {
    $rule = [Security.AccessControl.FileSystemAccessRule]::new(
      $grant.Sid, [Enum]::Parse([Security.AccessControl.FileSystemRights], $grant.Rights),
      $inherit, [Security.AccessControl.PropagationFlags]::None,
      [Security.AccessControl.AccessControlType]::Allow)
    $acl.SetAccessRule($rule)
  }
  Set-Acl -LiteralPath $stage -AclObject $acl -ErrorAction Stop
  if (!(Get-Acl -LiteralPath $stage).AreAccessRulesProtected) {
    throw 'E_INSTALLER_TEST_STAGE_ACL_UNPROTECTED'
  }
  foreach ($relative in @(
    'scripts/windows-registry-snapshot.ps1',
    'scripts/operator-ui-bundle.mjs',
    'test/security/windows-installer-acceptance.ps1',
    'test/security/test-windows-installer-registry-snapshot.ps1',
    'test/security/test-windows-installer-registry-drift-evidence.ps1'
  )) {
    $source = Join-Path $sourceRoot $relative
    $destination = Join-Path $stage $relative
    New-Item -Path (Split-Path $destination) -ItemType Directory -Force | Out-Null
    Copy-Item -LiteralPath $source -Destination $destination -ErrorAction Stop
    if ((Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash -cne
        (Get-FileHash -LiteralPath $destination -Algorithm SHA256).Hash) {
      throw 'E_INSTALLER_TEST_STAGED_SOURCE_CHANGED'
    }
  }
  $setup = Join-Path $stage 'UNPUBLISHED-jdc-installer-win32-x64.exe'
  Copy-Item -LiteralPath $InstallerPath -Destination $setup -ErrorAction Stop
  if ((Get-FileHash -LiteralPath $setup -Algorithm SHA256).Hash -cne $installerHash) {
    throw 'E_INSTALLER_STAGED_BINARY_HASH_MISMATCH'
  }
  $arguments = @(
    '-NoProfile', '-NonInteractive', '-File',
    (Join-Path $stage 'test/security/windows-installer-acceptance.ps1'),
    '-InstallerPath', $setup,
    '-ExpectedSid', $sid.Value,
    '-ExpectedCommit', $SourceCommit,
    '-ExpectedVersion', $Version,
    '-NodeExecutable', ('"' + $node + '"'),
    '-FirewallSignalEvent', $signalName,
    '-FirewallResumeEvent', $resumeName
  )
  $child = Start-Process -FilePath $pwsh -Credential $credential -LoadUserProfile `
    -ArgumentList $arguments -WorkingDirectory $stage -PassThru `
    -RedirectStandardOutput $stdout -RedirectStandardError $stderr -ErrorAction Stop
  $firewallBefore = $null
  foreach ($checkpoint in @('BASELINE', 'INSTALLED', 'UNINSTALLED')) {
    if (!$signalEvent.WaitOne(180000)) {
      if ($child.HasExited) {
        Write-SanitizedChildEvidence -ErrorPath $stderr
        throw ("E_INSTALLER_ISOLATED_CHILD_EXIT_BEFORE_" + $checkpoint)
      }
      throw ("E_INSTALLER_FIREWALL_CHECKPOINT_TIMEOUT_" + $checkpoint)
    }
    $snapshot = Get-FirewallSnapshot
    if ($checkpoint -eq 'BASELINE') {
      $firewallBefore = $snapshot
    } else {
      Assert-HostFirewallSnapshotUnchanged -Before $firewallBefore `
        -Current $snapshot -Phase $checkpoint
    }
    if (!$resumeEvent.Set()) { throw 'E_INSTALLER_FIREWALL_HOST_RESUME_FAILED' }
  }
  if (!$child.WaitForExit(180000)) { throw 'E_INSTALLER_ISOLATED_CHILD_EXIT_TIMEOUT' }
  if ($null -eq $child.ExitCode -or $child.ExitCode -ne 0) {
    Write-SanitizedChildEvidence -ErrorPath $stderr
    throw "E_INSTALLER_ISOLATED_CHILD_FAILED_EXIT_$($child.ExitCode)"
  }
  $output = Get-Content -LiteralPath $stdout -Raw -ErrorAction Stop
  if ($output -notmatch 'WINDOWS_ISOLATED_PRINCIPAL_INSTALL_UNINSTALL=PASS') {
    throw 'E_INSTALLER_CHILD_SUCCESS_WITNESS_MISSING'
  }
  Write-Output 'WINDOWS_ISOLATED_PRINCIPAL_ACCEPTANCE=PASS'
  $child.Dispose()
  $child = $null

  # Separate clean-room administrative candidate, never a migration or a
  # privileged launch of the per-user installation. Reuse the isolated user.
  $protectedRoot = Join-Path ([Environment]::GetFolderPath(
    [Environment+SpecialFolder]::ProgramFiles)) 'RDesktopCommander Managed Candidate'
  $protectedKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{B3A49286-DB7B-4BD1-B84D-9DC922260810}_is1'
  $protectedShortcut = Join-Path ([Environment]::GetFolderPath(
    [Environment+SpecialFolder]::CommonPrograms)) 'RDesktopCommander Managed Candidate - Tunnel Operator.lnk'
  foreach ($path in @($protectedRoot, $protectedKey, $protectedShortcut)) {
    if (Test-Path -LiteralPath $path) { throw 'E_PROTECTED_INSTALL_PREEXISTING_RESOURCE' }
  }
  $protectedLifecycleBefore = Get-ProtectedLifecycleSnapshot
  $protectedSetup = Join-Path $stage 'UNPUBLISHED-jdc-managed-custody-win32-x64.exe'
  Copy-Item -LiteralPath $ProtectedInstallerPath -Destination $protectedSetup -ErrorAction Stop
  if ((Get-FileHash -LiteralPath $protectedSetup -Algorithm SHA256).Hash -cne
      (Get-FileHash -LiteralPath $ProtectedInstallerPath -Algorithm SHA256).Hash) {
    throw 'E_PROTECTED_INSTALL_STAGED_BINARY_HASH_MISMATCH'
  }
  function Invoke-ProtectedInstaller([string]$Executable, [string[]]$Arguments) {
    $process = Start-Process -FilePath $Executable -ArgumentList $Arguments `
      -WorkingDirectory $stage -Wait -PassThru -ErrorAction Stop
    try { return $process.ExitCode } finally { $process.Dispose() }
  }
  $installArgs = @('/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART', '/SP-')
  $protectedUninstaller = Join-Path $protectedRoot 'unins000.exe'
  $protectedUninstallData = Join-Path $protectedRoot 'unins000.dat'
  $uninstallerHash = $null
  $uninstallDataHash = $null
  $protectedFailure = $null
  $custodyVerified = $false
  try {
    # /DIR must not redirect an elevated payload away from the fixed root.
    # Inno code 7 specifically witnesses PrepareToInstall refusing the target.
    $wrongTarget = Join-Path $stage 'wrong-install-root'
    if ((Invoke-ProtectedInstaller $protectedSetup ($installArgs + @('/DIR="' + $wrongTarget + '"'))) -ne 7 -or
        (Test-Path -LiteralPath $wrongTarget) -or (Test-Path -LiteralPath $protectedRoot) -or
        (Test-Path -LiteralPath $protectedKey) -or (Test-Path -LiteralPath $protectedShortcut)) {
      throw 'E_PROTECTED_INSTALL_REDIRECT_ACCEPTED'
    }
    Assert-ProtectedLifecycleUnchanged $protectedLifecycleBefore REDIRECT_REFUSED
    if ((Invoke-ProtectedInstaller $protectedSetup $installArgs) -ne 0) {
      throw 'E_PROTECTED_INSTALL_FAILED'
    }
    if (!(Test-Path -LiteralPath $protectedKey) -or !(Test-Path -LiteralPath $protectedShortcut) -or
        !(Test-Path -LiteralPath $protectedUninstaller -PathType Leaf) -or
        !(Test-Path -LiteralPath $protectedUninstallData -PathType Leaf)) {
      throw 'E_PROTECTED_INSTALL_REGISTRATION_MISSING'
    }
    $registration = Get-ItemProperty -LiteralPath $protectedKey
    if ($registration.DisplayName -cne 'RDesktopCommander Managed Candidate' -or
        $registration.DisplayVersion -cne $Version -or
        [IO.Path]::GetFullPath($registration.InstallLocation).TrimEnd('\') -ine $protectedRoot) {
      throw 'E_PROTECTED_INSTALL_REGISTRATION_MISMATCH'
    }
    foreach ($path in @($protectedRoot, $protectedUninstaller, $protectedUninstallData)) {
      if ((Get-Item -LiteralPath $path -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw 'E_PROTECTED_INSTALL_UNINSTALLER_CUSTODY_INVALID'
      }
    }
    $uninstallerHash = (Get-FileHash -LiteralPath $protectedUninstaller -Algorithm SHA256).Hash
    $uninstallDataHash = (Get-FileHash -LiteralPath $protectedUninstallData -Algorithm SHA256).Hash
    & $node (Join-Path $stage 'scripts/operator-ui-bundle.mjs') verify-installed $protectedRoot $SourceCommit
    if ($LASTEXITCODE -ne 0) { throw 'E_PROTECTED_INSTALL_OVERLAY_INVALID' }
    $worker = Join-Path $protectedRoot 'interaction-worker\RDesktopCommander.InteractionWorker.exe'
    function Assert-InstalledWorkerDigest {
      if (!(Test-Path -LiteralPath $worker -PathType Leaf) -or
          (Get-FileHash -LiteralPath $worker -Algorithm SHA256).Hash -ine $InteractionWorkerSha256) {
        throw 'E_PROTECTED_WORKER_DIGEST_MISMATCH'
      }
    }
    Assert-InstalledWorkerDigest
    $entrypoint = Join-Path $protectedRoot 'dist\index.js'
    $before = (Get-FileHash -LiteralPath $entrypoint -Algorithm SHA256).Hash
    if ((Invoke-ProtectedInstaller $protectedSetup $installArgs) -ne 7) {
      throw 'E_PROTECTED_INSTALL_ADOPTION_ACCEPTED'
    }
    Assert-ProtectedLifecycleUnchanged $protectedLifecycleBefore ADOPTION_REFUSED
    $child = Start-Process -FilePath $pwsh -Credential $credential -LoadUserProfile `
      -ArgumentList ($arguments + @('-ProtectedInstallRoot', ('"' + $protectedRoot + '"'))) `
      -WorkingDirectory $stage -PassThru -RedirectStandardOutput $stdout `
      -RedirectStandardError $stderr -ErrorAction Stop
    if (!$child.WaitForExit(180000)) { throw 'E_PROTECTED_INSTALL_CHILD_TIMEOUT' }
    if ($child.ExitCode -ne 0) {
      Write-SanitizedChildEvidence -ErrorPath $stderr
      throw 'E_PROTECTED_INSTALL_CHILD_FAILED'
    }
    if ((Get-Content -LiteralPath $stdout -Raw) -notmatch '(?m)^WINDOWS_PROTECTED_INSTALL_CUSTODY=PASS\r?$' -or
        (Get-FileHash -LiteralPath $entrypoint -Algorithm SHA256).Hash -cne $before) {
      throw 'E_PROTECTED_INSTALL_CUSTODY_WITNESS_MISSING'
    }
    Assert-InstalledWorkerDigest
    $custodyVerified = $true
    Assert-ProtectedLifecycleUnchanged $protectedLifecycleBefore INSTALLED
    Assert-HostFirewallSnapshotUnchanged -Before $firewallBefore -Current (Get-FirewallSnapshot) -Phase INSTALLED
  } catch {
    $protectedFailure = $_
    throw
  } finally {
    try {
    # Do not race the child or uninstall a pre-existing product.
    if ($null -ne $child) {
      if (!$child.HasExited) {
        $child.Kill()
        if (!$child.WaitForExit(30000)) { throw 'E_PROTECTED_INSTALL_CHILD_CLEANUP_TIMEOUT' }
      }
      $child.Dispose()
      $child = $null
    }
    if ($custodyVerified -and $null -ne $uninstallerHash) {
      if ($null -eq $uninstallDataHash) { throw 'E_PROTECTED_INSTALL_UNINSTALLER_CUSTODY_INVALID' }
      $uninstallItem = Get-Item -LiteralPath $protectedUninstaller -Force
      $dataItem = Get-Item -LiteralPath $protectedUninstallData -Force
      $rootItem = Get-Item -LiteralPath $protectedRoot -Force
      if (!$rootItem.PSIsContainer -or $uninstallItem.PSIsContainer -or $dataItem.PSIsContainer -or
          ($rootItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
          ($uninstallItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
          ($dataItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
          (Get-FileHash -LiteralPath $protectedUninstaller -Algorithm SHA256).Hash -cne $uninstallerHash -or
          (Get-FileHash -LiteralPath $protectedUninstallData -Algorithm SHA256).Hash -cne $uninstallDataHash) {
        throw 'E_PROTECTED_INSTALL_UNINSTALLER_CUSTODY_INVALID'
      }
      if ((Invoke-ProtectedInstaller $protectedUninstaller @('/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART')) -ne 0) {
        throw 'E_PROTECTED_INSTALL_UNINSTALL_FAILED'
      }
    }
    if (!$custodyVerified -and (Test-Path -LiteralPath $protectedRoot)) {
      # The disposable runner will be destroyed; do not elevate an untrusted uninstaller.
      throw 'E_PROTECTED_INSTALL_CUSTODY_CLEANUP_UNSAFE'
    }
    foreach ($path in @($protectedRoot, $protectedKey, $protectedShortcut)) {
      if (Test-Path -LiteralPath $path) { throw 'E_PROTECTED_INSTALL_RESOURCE_REMAINS' }
    }
    Assert-ProtectedLifecycleUnchanged $protectedLifecycleBefore UNINSTALLED
    Assert-HostFirewallSnapshotUnchanged -Before $firewallBefore -Current (Get-FirewallSnapshot) -Phase UNINSTALLED
    } catch {
      if ($null -eq $protectedFailure) { throw }
      # Preserve the pending primary exception; disclose only fixed cleanup evidence.
      $cleanupCode = $_.Exception.Message
      if ($cleanupCode -cmatch '^E_PROTECTED_INSTALL_[A-Z_]+$') {
        [Console]::Error.WriteLine($cleanupCode)
      } else {
        [Console]::Error.WriteLine('E_PROTECTED_INSTALL_CLEANUP_AFTER_PRIMARY_FAILURE')
      }
    }
  }
  Write-Output 'WINDOWS_PROTECTED_INSTALL_CUSTODY=PASS'
  Write-Output 'WINDOWS_PROTECTED_INSTALL_LIFECYCLE=PASS'
 } catch {
  $primaryFailure = $_
  throw
 } finally {
  # Reap the child before unloading/deleting its profile even when the host
  # observer fails, times out, or rejects an actual firewall modification.
  if ($null -ne $child) {
    try {
      if (!$child.HasExited) {
        $child.Kill()
        if (!$child.WaitForExit(30000)) { $cleanupFailures.Add('CHILD_PROCESS') }
      }
    } catch { $cleanupFailures.Add('CHILD_PROCESS') }
    try { $child.Dispose() }
    catch { $cleanupFailures.Add('CHILD_DISPOSE') }
  }
  if ($null -ne $signalEvent) {
    try { $signalEvent.Dispose() }
    catch { $cleanupFailures.Add('SIGNAL_EVENT') }
  }
  if ($null -ne $resumeEvent) {
    try { $resumeEvent.Dispose() }
    catch { $cleanupFailures.Add('RESUME_EVENT') }
  }
  # The runner is disposable, but CI still verifies complete owned cleanup.
  if ($null -ne $createdAccount) {
    try {
      $profile = @(Get-CimInstance Win32_UserProfile -ErrorAction Stop |
        Where-Object { $_.SID -ceq $createdAccount.SID.Value })
      foreach ($entry in $profile) {
        Remove-CimInstance -InputObject $entry -ErrorAction Stop
        if (Test-Path -LiteralPath $entry.LocalPath -ErrorAction Stop) { throw 'E_INSTALLER_PROFILE_FILES_REMAIN' }
      }
      if (@(Get-CimInstance Win32_UserProfile -ErrorAction Stop | Where-Object SID -ceq $createdAccount.SID.Value).Count -or
          (Test-Path -LiteralPath ('Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\' + $createdAccount.SID.Value))) {
        throw 'E_INSTALLER_PROFILE_REGISTRATION_REMAINS'
      }
    } catch { $cleanupFailures.Add('USER_PROFILE') }
    try {
      Remove-LocalUser -SID $createdAccount.SID -ErrorAction Stop
      if (@(Get-LocalUser -ErrorAction Stop | Where-Object SID -eq $createdAccount.SID).Count) {
        throw 'E_INSTALLER_LOCAL_USER_REMAINS'
      }
    }
    catch { $cleanupFailures.Add('LOCAL_USER') }
  }
  foreach ($path in @($stage, $stdout, $stderr)) {
    try {
      if (Test-Path -LiteralPath $path -ErrorAction Stop) {
        Remove-Item -LiteralPath $path -Recurse -Force -ErrorAction Stop
      }
    } catch { $cleanupFailures.Add('OWNED_FILES') }
  }
  if ($cleanupFailures.Count -ne 0) {
    $cleanupMessage = 'E_INSTALLER_ISOLATED_TEST_CLEANUP_FAILED_' + ($cleanupFailures -join '_')
    if ($null -eq $primaryFailure) { throw $cleanupMessage }
    [Console]::Error.WriteLine($cleanupMessage)
  }
}
