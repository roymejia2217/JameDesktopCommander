# Dot-sourced only by the explicit local composed acceptance driver.
# All objects belong to one disposable test; no existing account is enabled.
function New-ComposedEvent([string]$suffix) {
    $acl = [Security.AccessControl.EventWaitHandleSecurity]::new()
    $acl.SetAccessRuleProtection($true,$false)
    $acl.SetOwner($admin)
    foreach ($sid in @($admin,$system)) {
        $acl.AddAccessRule([Security.AccessControl.EventWaitHandleAccessRule]::new($sid,'FullControl','Allow'))
    }
    $rights = [Security.AccessControl.EventWaitHandleRights]::Synchronize -bor [Security.AccessControl.EventWaitHandleRights]::Modify
    $acl.AddAccessRule([Security.AccessControl.EventWaitHandleAccessRule]::new($identity.User,$rights,'Allow'))
    $created = $false
    $name = 'Global\RDC-410-' + $id + '-' + $suffix
    if ($PSVersionTable.PSEdition -eq 'Desktop') {
        $event = [Threading.EventWaitHandle]::new($false,[Threading.EventResetMode]::ManualReset,$name,[ref]$created,$acl)
    } else {
        $event = [System.Threading.EventWaitHandleAcl]::Create($false,[Threading.EventResetMode]::ManualReset,$name,[ref]$created,$acl)
    }
    if (!$created) { $event.Dispose(); throw 'E_COMPOSED_EVENT_COLLISION' }
    $composed.Events.Add($event)
    return $event
}
function Copy-ComposedFile([string]$source,[string]$target,[Security.Principal.SecurityIdentifier[]]$readers) {
    if (!(Test-Path -LiteralPath $source -PathType Leaf)) { throw 'E_COMPOSED_ARTIFACT_MISSING' }
    Copy-Item -LiteralPath $source -Destination $target
    Set-ExactRoot $target $readers
    if ((Get-FileHash -LiteralPath $source).Hash -cne (Get-FileHash -LiteralPath $target).Hash) {
        throw 'E_COMPOSED_ARTIFACT_DIGEST'
    }
}
function Initialize-ComposedFixture {
    Import-Module Microsoft.PowerShell.LocalAccounts -ErrorAction Stop
    $name = 'rdcop-' + $id.Substring(0,8)
    if (Get-LocalUser -Name $name -ErrorAction SilentlyContinue) { throw 'E_COMPOSED_ACCOUNT_COLLISION' }
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    $bytes = [byte[]]::new(32)
    try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
    $password = ConvertTo-SecureString ('Aa1!' + [Convert]::ToBase64String($bytes)) -AsPlainText -Force
    [Array]::Clear($bytes,0,$bytes.Length)
    try {
        $account = New-LocalUser -Name $name -Password $password -Description 'Disposable RDC composed acceptance operator'
        $composed.Account = $account
        $composed.Password = $password
    } catch { $password.Dispose(); throw }
    if ($account.SID -eq $identity.User -or @(Get-LocalGroupMember -SID $admin | Where-Object SID -eq $account.SID).Count) {
        throw 'E_COMPOSED_OPERATOR_NOT_INDEPENDENT'
    }
    $operatorDir = Join-Path $stage 'operator-client'
    $workerDir = Join-Path $stage 'interaction-worker'
    $fixtureDir = Join-Path $stage 'interaction-fixture'
    $resultsDir = Join-Path $stage 'results'
    foreach ($dir in @($operatorDir,$workerDir,$fixtureDir,$resultsDir)) {
        New-Item -ItemType Directory -Path $dir | Out-Null
        Set-ExactRoot $dir @()
    }
    $composed.Client = Join-Path $operatorDir 'jdc-interaction-scm-proof.exe'
    Copy-ComposedFile (Join-Path $native 'jdc-interaction-scm-proof.exe') $composed.Client @($account.SID)
    $workerExe = Join-Path $workerDir 'RDesktopCommander.InteractionWorker.exe'
    $fixtureExe = Join-Path $fixtureDir 'RDesktopCommander.InteractionFixture.exe'
    Copy-ComposedFile (Join-Path $repo 'companion/windows-ui/RDesktopCommander.InteractionWorker/obj/scm-worker-publish/RDesktopCommander.InteractionWorker.exe') $workerExe @($identity.User)
    Copy-ComposedFile (Join-Path $repo 'companion/windows-ui/RDesktopCommander.InteractionFixture/obj/scm-fixture-publish/RDesktopCommander.InteractionFixture.exe') $fixtureExe @($identity.User)
    Set-ExactRoot $workerDir @($identity.User) -Final
    Set-ExactRoot $fixtureDir @($identity.User) -Final
    $acl = Get-Acl -LiteralPath $resultsDir
    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($identity.User,'Modify','ObjectInherit','None','Allow'))
    Set-Acl -LiteralPath $resultsDir -AclObject $acl
    $policyFile = Join-Path $stage 'interaction-policy.json'
    $policy = @{version=1;operatorSid=$account.SID.Value;workerSid=$identity.User.Value} | ConvertTo-Json -Compress
    [IO.File]::WriteAllText($policyFile,$policy,[Text.UTF8Encoding]::new($false))
    Set-ExactRoot $policyFile @()
    $composed.Ready = New-ComposedEvent 'ready'
    $composed.Clicked = New-ComposedEvent 'clicked'
    $composed.Stop = New-ComposedEvent 'stop'
    $task = 'RDC-410-Interaction-' + $id
    if (Get-ScheduledTask -TaskName $task -ErrorAction SilentlyContinue) { throw 'E_COMPOSED_TASK_COLLISION' }
    $action = New-ScheduledTaskAction -Execute $fixtureExe -Argument ($id + ' 120') -WorkingDirectory $fixtureDir
    $principal = New-ScheduledTaskPrincipal -UserId $identity.Name -LogonType Interactive -RunLevel Limited
    $settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Seconds 215) -MultipleInstances IgnoreNew
    Register-ScheduledTask -TaskName $task -Action $action -Principal $principal -Settings $settings | Out-Null
    $composed.Task = $task
    Start-ScheduledTask -TaskName $task
    Write-Output 'COMPOSED_FIXTURE_AWAITING_FOREGROUND'
    if (!$composed.Ready.WaitOne([TimeSpan]::FromSeconds(125))) {
        $state = Get-ScheduledTask -TaskName $task
        $info = Get-ScheduledTaskInfo -TaskName $task
        Write-Output ('COMPOSED_FIXTURE_STARTUP taskState={0} taskResult={1}' -f $state.State,$info.LastTaskResult)
        throw 'E_COMPOSED_FIXTURE_NOT_READY'
    }
    $selection = Get-Content -LiteralPath (Join-Path $resultsDir 'ready.json') -Raw | ConvertFrom-Json
    if ([uint32]$selection.session -eq 0 -or [uint32]$selection.pid -eq 0 -or [uint64]$selection.hwnd -eq 0 -or [int64]$selection.created -le 0) {
        throw 'E_COMPOSED_SELECTION_INVALID'
    }
    $composed.Process = Get-Process -Id ([int]$selection.pid) -ErrorAction Stop
    $null = $composed.Process.Handle
    if ($composed.Process.Path -ine $fixtureExe -or $composed.Process.SessionId -ne [int]$selection.session -or
        $composed.Process.StartTime.ToFileTimeUtc() -ne [int64]$selection.created) { throw 'E_COMPOSED_TARGET_IDENTITY' }
    $composed.Selection = $selection
    $selectionFile = Join-Path $operatorDir 'selection.json'
    $wire = @{session=[uint32]$selection.session;pid=[uint32]$selection.pid;hwnd=[uint64]$selection.hwnd;created=[int64]$selection.created;channel=$id} | ConvertTo-Json -Compress
    [IO.File]::WriteAllText($selectionFile,$wire,[Text.UTF8Encoding]::new($false))
    Set-ExactRoot $selectionFile @($account.SID)
    Set-ExactRoot $operatorDir @($account.SID) -Final
    # Keep the host and temporary operator able to traverse the installed root;
    # their individual payloads retain separate exact read-only ACLs.
    Set-ExactRoot $stage @($identity.User,$hostSid,$account.SID) -Final
}
function Invoke-ComposedOperator {
    $info = [Diagnostics.ProcessStartInfo]::new()
    $info.FileName = $composed.Client
    $info.WorkingDirectory = Split-Path -Parent $composed.Client
    $info.UseShellExecute = $false
    $info.UserName = $composed.Account.Name
    $info.Domain = $env:COMPUTERNAME
    $info.Password = $composed.Password
    $info.Arguments = '--composed-operator-client'
    $info.EnvironmentVariables.Clear()
    $info.EnvironmentVariables['SystemRoot'] = $env:SystemRoot
    $info.EnvironmentVariables['WINDIR'] = $env:SystemRoot
    $info.EnvironmentVariables['ProgramFiles'] = $env:ProgramFiles
    $child = [Diagnostics.Process]::Start($info)
    if (!$child) { throw 'E_COMPOSED_OPERATOR_START' }
    try {
        if (!$child.WaitForExit(85000)) {
            $child.Kill()
            if (!$child.WaitForExit(5000)) { throw 'E_COMPOSED_OPERATOR_REMAINS' }
            throw 'E_COMPOSED_OPERATOR_TIMEOUT'
        }
        if ($child.ExitCode -ne 0) {
            $state = Get-CimInstance Win32_Service -Filter "Name='$launcher'"
            Write-Output ('COMPOSED_OPERATOR_REJECTED serviceState={0} specificExit={1}' -f $state.State,$state.ServiceSpecificExitCode)
            throw 'E_COMPOSED_OPERATOR_NOT_READY'
        }
    } finally { $child.Dispose() }
    Write-Output 'COMPOSED_OPERATOR_AUTHENTICATED_READY'
}
function Remove-ComposedFixture {
    $errors = [Collections.Generic.List[string]]::new()
    if ($composed.Stop) { $null = $composed.Stop.Set() }
    if ($composed.Task) {
        try {
            Stop-ScheduledTask -TaskName $composed.Task -ErrorAction SilentlyContinue
            Unregister-ScheduledTask -TaskName $composed.Task -Confirm:$false -ErrorAction Stop
            if (Get-ScheduledTask -TaskName $composed.Task -ErrorAction SilentlyContinue) { throw 'E_COMPOSED_TASK_REMAINS' }
        } catch { $errors.Add('task') }
    }
    if ($composed.Process) {
        try { if (!$composed.Process.WaitForExit(10000)) { throw 'E_COMPOSED_PROCESS_REMAINS' } }
        catch { $errors.Add('process') }
        finally { $composed.Process.Dispose() }
    }
    foreach ($event in $composed.Events) { $event.Dispose() }
    if ($composed.Account) {
        $sid = $composed.Account.SID
        try {
            foreach ($profile in @(Get-CimInstance Win32_UserProfile | Where-Object SID -ceq $sid.Value)) {
                if ($profile.Loaded) { throw 'E_COMPOSED_PROFILE_LOADED' }
                Remove-CimInstance -InputObject $profile -ErrorAction Stop
                if (Test-Path -LiteralPath $profile.LocalPath) { throw 'E_COMPOSED_PROFILE_REMAINS' }
            }
            if (Test-Path -LiteralPath ('HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\' + $sid.Value)) { throw 'E_COMPOSED_PROFILE_KEY_REMAINS' }
        } catch { $errors.Add('profile') }
        try {
            Remove-LocalUser -SID $sid -ErrorAction Stop
            if (@(Get-LocalUser | Where-Object SID -eq $sid).Count) { throw 'E_COMPOSED_ACCOUNT_REMAINS' }
        } catch { $errors.Add('account') }
        finally { $composed.Password.Dispose() }
    }
    if ($errors.Count) { throw ('E_COMPOSED_CLEANUP_' + ($errors -join '_')) }
}
