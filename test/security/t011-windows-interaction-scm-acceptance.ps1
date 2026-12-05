# Non-release acceptance: hosted Windows VM or explicitly authorized local
# fixed-fixture proof. Never a production install or arbitrary window grant.
param([switch]$LocalInteractiveFixture, [ValidateRange(20,120)][int]$ActivationTimeoutSeconds = 20)
$ErrorActionPreference = 'Stop'
$hosted = $env:GITHUB_ACTIONS -eq 'true' -and $env:RUNNER_ENVIRONMENT -eq 'github-hosted'
if ($env:OS -ne 'Windows_NT' -or (!$hosted -and !$LocalInteractiveFixture) -or
    ($LocalInteractiveFixture -and $env:GITHUB_ACTIONS -eq 'true')) {
  throw 'E_INTERACTION_ACCEPTANCE_DISPOSABLE_RUNNER_REQUIRED'
}
if (!$LocalInteractiveFixture -and $ActivationTimeoutSeconds -ne 20) { throw 'E_INTERACTION_LOCAL_ACTIVATION_ONLY' }
if ($LocalInteractiveFixture) {
  Write-Output 'LOCAL_FIXED_INTERACTION_FIXTURE_NONRELEASE'
}
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]::new($identity)
if (!$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  throw 'E_INTERACTION_ACCEPTANCE_ADMIN_REQUIRED'
}
$repo = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
$name = 'RDesktopCommanderInteractionLauncher'
$id = [Guid]::NewGuid().ToString('N')
$stage = Join-Path $env:ProgramFiles ('RDC-410-Interaction-' + $id)
$taskName = 'RDC-410-Interaction-' + $id
$fixtureSource = Join-Path $repo 'companion/windows-ui/RDesktopCommander.InteractionFixture/obj/scm-fixture-publish/RDesktopCommander.InteractionFixture.exe'
$workerSource = Join-Path $repo 'companion/windows-ui/RDesktopCommander.InteractionWorker/obj/scm-worker-publish/RDesktopCommander.InteractionWorker.exe'
$serviceSource = Join-Path $repo 'native/authority-service/target/debug/jdc-interaction-scm-proof.exe'
$sc = Join-Path $env:SystemRoot 'System32/sc.exe'
$admin = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
$system = [Security.Principal.SecurityIdentifier]::new('S-1-5-18')
$createdService = $false
$createdTask = $false
$createdStage = $false
$ready = $clicked = $applied = $stop = $null
$fixtureProcess = $null
$failure = $null
$cleanupFailure = $null
function Invoke-Sc([string[]]$arguments) {
  & $sc @arguments | Out-Null
  if ($LASTEXITCODE -ne 0) { throw 'E_INTERACTION_SCM_COMMAND_FAILED' }
}
function Set-ExactAcl([string]$path, [bool]$writableResults = $false) {
  $item = Get-Item -LiteralPath $path -Force
  if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'E_INTERACTION_STAGE_REPARSE' }
  $acl = Get-Acl -LiteralPath $path
  $acl.SetAccessRuleProtection($true, $false)
  foreach ($trustee in @($acl.Access | ForEach-Object IdentityReference | Select-Object -Unique)) {
    $acl.PurgeAccessRules($trustee)
  }
  $acl.SetOwner($admin)
  $inherit = [Security.AccessControl.InheritanceFlags]::None
  if ($writableResults) {
    $inherit = [Security.AccessControl.InheritanceFlags]::ObjectInherit
  }
  foreach ($entry in @(
    @{Sid=$admin;Rights='FullControl';Inherit=$inherit},
    @{Sid=$system;Rights='FullControl';Inherit=$inherit},
    @{Sid=$identity.User;Rights=$(if ($writableResults) {'Modify'} else {'ReadAndExecute'});Inherit=$inherit}
  )) {
    $rule = [Security.AccessControl.FileSystemAccessRule]::new(
      $entry.Sid, [Security.AccessControl.FileSystemRights]$entry.Rights,
      $entry.Inherit, [Security.AccessControl.PropagationFlags]::None,
      [Security.AccessControl.AccessControlType]::Allow)
    $acl.SetAccessRule($rule)
  }
  Set-Acl -LiteralPath $path -AclObject $acl
  if (!(Get-Acl -LiteralPath $path).AreAccessRulesProtected) {
    throw 'E_INTERACTION_STAGE_ACL_NOT_PROTECTED'
  }
}
function New-OwnedEvent([string]$suffix, [Security.AccessControl.EventWaitHandleSecurity]$acl) {
  $created = $false
  $eventName = 'Global\RDC-410-' + $id + '-' + $suffix
  if ($PSVersionTable.PSEdition -eq 'Desktop') {
    $handle = [Threading.EventWaitHandle]::new(
      $false, [Threading.EventResetMode]::ManualReset, $eventName, [ref]$created, $acl)
  } else {
    $handle = [System.Threading.EventWaitHandleAcl]::Create(
      $false, [Threading.EventResetMode]::ManualReset, $eventName, [ref]$created, $acl)
  }
  if (!$created) { $handle.Dispose(); throw 'E_INTERACTION_EVENT_COLLISION' }
  return $handle
}
function New-FixtureEvent([string]$suffix) {
  $acl = [Security.AccessControl.EventWaitHandleSecurity]::new()
  $rights = [Security.AccessControl.EventWaitHandleRights]::Synchronize -bor [Security.AccessControl.EventWaitHandleRights]::Modify
  $acl.AddAccessRule([Security.AccessControl.EventWaitHandleAccessRule]::new(
    $identity.User, $rights, [Security.AccessControl.AccessControlType]::Allow))
  return New-OwnedEvent $suffix $acl
}
function New-AppliedEvent {
  $acl = [Security.AccessControl.EventWaitHandleSecurity]::new()
  $acl.SetAccessRuleProtection($true, $false)
  $acl.SetOwner($admin)
  foreach ($sid in @($admin,$system)) {
    $acl.AddAccessRule([Security.AccessControl.EventWaitHandleAccessRule]::new(
      $sid, [Security.AccessControl.EventWaitHandleRights]::FullControl,
      [Security.AccessControl.AccessControlType]::Allow))
  }
  return New-OwnedEvent 'applied' $acl
}
function Assert-NoOwnedProcesses {
  $paths = @($serviceExe,$workerExe,$fixtureExe)
  $active = @(Get-CimInstance Win32_Process | Where-Object { $_.ExecutablePath -and $_.ExecutablePath -in $paths })
  if ($active.Count -ne 0) { throw 'E_INTERACTION_OWNED_PROCESS_REMAINS' }
}
try {
  if ((Get-Service -Name $name -ErrorAction SilentlyContinue) -or
      (Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue) -or
      (Test-Path -LiteralPath $stage)) { throw 'E_INTERACTION_ACCEPTANCE_COLLISION' }
  foreach ($source in @($fixtureSource,$workerSource,$serviceSource)) {
    if (!(Test-Path -LiteralPath $source -PathType Leaf)) { throw 'E_INTERACTION_PROOF_ARTIFACT_MISSING' }
  }
  # Do not create an interactive logon, change UAC, or unlock a session.
  # A missing eligible session is an explicit failed acceptance, not a skip.
  New-Item -ItemType Directory -Path $stage | Out-Null
  $createdStage = $true
  Set-ExactAcl $stage
  $workerDir = Join-Path $stage 'interaction-worker'
  $fixtureDir = Join-Path $stage 'interaction-fixture'
  $results = Join-Path $stage 'results'
  foreach ($dir in @($workerDir,$fixtureDir,$results)) { New-Item -ItemType Directory -Path $dir | Out-Null }
  $serviceExe = Join-Path $stage 'jdc-interaction-scm-proof.exe'
  $workerExe = Join-Path $workerDir 'RDesktopCommander.InteractionWorker.exe'
  $fixtureExe = Join-Path $fixtureDir 'RDesktopCommander.InteractionFixture.exe'
  foreach ($pair in @(@{Source=$serviceSource;Target=$serviceExe},@{Source=$workerSource;Target=$workerExe},@{Source=$fixtureSource;Target=$fixtureExe})) {
    Copy-Item -LiteralPath $pair.Source -Destination $pair.Target
    Set-ExactAcl $pair.Target
    if ((Get-FileHash -LiteralPath $pair.Source -Algorithm SHA256).Hash -cne
        (Get-FileHash -LiteralPath $pair.Target -Algorithm SHA256).Hash) { throw 'E_INTERACTION_PROOF_DIGEST_MISMATCH' }
  }
  Set-ExactAcl $workerDir
  Set-ExactAcl $fixtureDir
  Set-ExactAcl $results $true
  $ready = New-FixtureEvent 'ready'
  $clicked = New-FixtureEvent 'clicked'
  $stop = New-FixtureEvent 'stop'
  $applied = New-AppliedEvent
  $action = New-ScheduledTaskAction -Execute $fixtureExe -Argument ($id + ' ' + $ActivationTimeoutSeconds) -WorkingDirectory $fixtureDir
  $taskPrincipal = New-ScheduledTaskPrincipal -UserId $identity.Name -LogonType Interactive -RunLevel Limited
  $settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Seconds ($ActivationTimeoutSeconds + 105)) -MultipleInstances IgnoreNew
  Register-ScheduledTask -TaskName $taskName -Action $action -Principal $taskPrincipal -Settings $settings | Out-Null
  $createdTask = $true
  Start-ScheduledTask -TaskName $taskName
  if (!$ready.WaitOne([TimeSpan]::FromSeconds($ActivationTimeoutSeconds + 5))) {
    $task = Get-ScheduledTask -TaskName $taskName
    $info = Get-ScheduledTaskInfo -TaskName $taskName
    $runnerSession = (Get-Process -Id $PID).SessionId
    # Only numeric/status observations; no session names, user identity,
    # desktop content, credentials or command-line dumps.
    Write-Output ('INTERACTION_FIXTURE_STARTUP runnerSession={0} taskState={1} taskResult={2}' -f $runnerSession,$task.State,$info.LastTaskResult)
    switch ([uint32]$info.LastTaskResult) {
      10 { throw 'E_INTERACTION_FIXTURE_ARGUMENTS' }
      11 { throw 'E_INTERACTION_FIXTURE_NOT_INTERACTIVE' }
      12 { throw 'E_INTERACTION_FIXTURE_EVENT_OPEN' }
      13 { throw 'E_INTERACTION_FIXTURE_UI_START' }
      14 { throw 'E_INTERACTION_FIXTURE_NOT_FOREGROUND' }
      15 { throw 'E_INTERACTION_FIXTURE_READY_WITNESS' }
      16 { throw 'E_INTERACTION_FIXTURE_CLOSED_WITHOUT_ACTION' }
      default { throw 'E_INTERACTION_ELIGIBLE_DESKTOP_UNAVAILABLE' }
    }
  }
  $selection = Get-Content -LiteralPath (Join-Path $results 'ready.json') -Raw | ConvertFrom-Json
  if ([uint32]$selection.session -eq 0 -or [uint32]$selection.pid -eq 0 -or [uint64]$selection.hwnd -eq 0 -or [int64]$selection.created -le 0) {
    throw 'E_INTERACTION_SELECTION_INVALID'
  }
  $fixtureProcess = Get-Process -Id ([int]$selection.pid) -ErrorAction Stop
  $null = $fixtureProcess.Handle
  if ($fixtureProcess.SessionId -ne [int]$selection.session -or
      $fixtureProcess.StartTime.ToFileTimeUtc() -ne [int64]$selection.created) {
    throw 'E_INTERACTION_FIXTURE_IDENTITY_CHANGED'
  }
  # Preserve quoted executable paths under Windows PowerShell 5.1 as well
  # as PowerShell 7. Verify SCM configuration before starting the fixture.
  New-Service -Name $name -BinaryPathName ('"' + $serviceExe + '"') -StartupType Manual | Out-Null
  $createdService = $true
  $registered = Get-CimInstance Win32_Service -Filter "Name='$name'"
  if ($registered.PathName -cne ('"' + $serviceExe + '"') -or $registered.StartName -ine 'LocalSystem') {
    throw 'E_INTERACTION_SCM_CONFIG'
  }
  Invoke-Sc @('sidtype',$name,'unrestricted')
  Invoke-Sc @('privs',$name,'SeTcbPrivilege/SeAssignPrimaryTokenPrivilege/SeIncreaseQuotaPrivilege/SeImpersonatePrivilege/SeChangeNotifyPrivilege')
  $sddl = 'D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;LC;;;' + $identity.User.Value + ')'
  Invoke-Sc @('sdset',$name,$sddl)
  Invoke-Sc @('start',$name,[string]$selection.session,[string]$selection.pid,[string]$selection.hwnd,[string]$selection.created,$id)
  if (!$clicked.WaitOne([TimeSpan]::FromSeconds(40))) {
    $state = Get-CimInstance Win32_Service -Filter "Name='$name'"
    $task = Get-ScheduledTask -TaskName $taskName
    $info = Get-ScheduledTaskInfo -TaskName $taskName
    $uac = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
    Write-Output ('INTERACTION_ACTION_FAILURE serviceState={0} win32Exit={1} specificExit={2} taskState={3} taskResult={4} enableLUA={5}' -f $state.State,$state.ExitCode,$state.ServiceSpecificExitCode,$task.State,$info.LastTaskResult,$uac.EnableLUA)
    throw 'E_INTERACTION_REAL_BUTTON_NOT_INVOKED'
  }
  if (!$applied.WaitOne([TimeSpan]::FromSeconds(10))) { throw 'E_INTERACTION_SERVICE_APPLIED_WITNESS_MISSING' }
  Invoke-Sc @('stop',$name)
  $controller = Get-Service -Name $name
  $controller.WaitForStatus([ServiceProcess.ServiceControllerStatus]::Stopped,[TimeSpan]::FromSeconds(15))
  $state = Get-CimInstance Win32_Service -Filter "Name='$name'"
  if ($state.State -ne 'Stopped' -or $state.ExitCode -ne 0 -or $state.ServiceSpecificExitCode -ne 0 -or $state.ProcessId -ne 0) {
    throw 'E_INTERACTION_SCM_TERMINAL_VERDICT'
  }
  $null = $stop.Set()
  # The fixture exits 0 only after its actual WinForms Click event.
  if (!$fixtureProcess.WaitForExit(10000)) { throw 'E_INTERACTION_FIXTURE_EXIT_TIMEOUT' }
  if ($fixtureProcess.ExitCode -ne 0) { throw 'E_INTERACTION_FIXTURE_CLICK_WITNESS' }
  Assert-NoOwnedProcesses
  Write-Output 'T011_WINDOWS_SCM_INTERACTION_ACTUAL_EFFECT_PASS_NONRELEASE'
} catch { $failure = $_ } finally {
  try {
    if ($stop) { $null = $stop.Set() }
    if ($createdService) {
      $controller = Get-Service -Name $name -ErrorAction Stop
      if ($controller.Status -ne [ServiceProcess.ServiceControllerStatus]::Stopped) {
        Stop-Service -Name $name
        $controller.WaitForStatus([ServiceProcess.ServiceControllerStatus]::Stopped,[TimeSpan]::FromSeconds(15))
      }
      $controller.Dispose()
      Invoke-Sc @('delete',$name)
    }
    if ($createdTask) {
      Stop-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
      Unregister-ScheduledTask -TaskName $taskName -Confirm:$false
    }
    if ($createdStage) {
      if ($serviceExe -and $workerExe -and $fixtureExe) { Assert-NoOwnedProcesses }
      if (Get-Service -Name $name -ErrorAction SilentlyContinue) { throw 'E_INTERACTION_SERVICE_REMAINS' }
      if (@(Get-ChildItem -LiteralPath $stage -Recurse -Force | Where-Object { $_.Attributes -band [IO.FileAttributes]::ReparsePoint }).Count) {
        throw 'E_INTERACTION_CLEANUP_REPARSE'
      }
      Remove-Item -LiteralPath $stage -Recurse -Force
    }
  } catch { $cleanupFailure = $_ } finally {
    foreach ($event in @($ready,$clicked,$applied,$stop)) { if ($event) { $event.Dispose() } }
    if ($fixtureProcess) { $fixtureProcess.Dispose() }
  }
}
if ($failure) { throw $failure }
if ($cleanupFailure) { throw $cleanupFailure }
Write-Output 'T011_WINDOWS_SCM_INTERACTION_CLEANUP_PASS_NONRELEASE'
