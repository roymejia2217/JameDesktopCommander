// OC-07.2e: fail-closed, test-only guard for the existing public native artifact.
const ALLOWED = new Set([
  'native/capability-probe/Cargo.lock',
  'native/capability-probe/target/release/jdc-capability-probe.node',
]);

function reject(reason) {
  throw new Error('E_T011_ARTIFACT_POLICY: ' + reason);
}

// The only additional job is a mandatory, fresh Windows hosted runner
// with no job outputs, dependencies, permission override or artifact actions.
// Exact action/step inventory prevents an implicit artifact/cache handoff.
function validateIsolatedStorageJob(job) {
  const keys = ['name', 'runs-on', 'steps', 'timeout-minutes'];
  if (Object.keys(job).sort().join(',') !== keys.join(',') ||
      job['runs-on'] !== 'windows-2025' || job['timeout-minutes'] !== 30 ||
      !Array.isArray(job.steps)) {
    reject('isolated storage job boundary changed');
  }
  const ids = [
    'scm_storage_checkout', 'scm_storage_rust', 'scm_storage_node',
    'scm_storage_dependencies', 'scm_storage_runtime', 'scm_storage_default',
    'scm_storage_custody', 'scm_storage_native', 'windows_scm_admitted_storage',
  ];
  if (job.steps.map(step => step.id).join(',') !== ids.join(',')) {
    reject('isolated storage step inventory changed');
  }
  const [checkout, rust, node, dependencies, runtime, baseline, custody, native, acceptance] = job.steps;
  for (const step of job.steps) {
    const allowed = step === checkout || step === node
      ? ['id', 'name', 'uses', 'with'] : ['id', 'name', 'run', 'shell'];
    if (Object.keys(step).some(key => !allowed.includes(key))) {
      reject('isolated step configuration changed');
    }
  }
  const exactRef = '$' + '{{ github.event.pull_request.head.sha || github.sha }}';
  if (checkout.uses !== 'actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803' ||
      checkout.with?.ref !== exactRef || checkout.with?.['persist-credentials'] !== false ||
      Object.keys(checkout.with).length !== 2 ||
      node.uses !== 'actions/setup-node@249970729cb0ef3589644e2896645e5dc5ba9c38' ||
      node.with?.['node-version'] !== 24 || node.with?.['package-manager-cache'] !== false ||
      Object.keys(node.with).length !== 2 ||
      rust.run !== 'rustup toolchain install 1.91.1 --profile minimal --component clippy' ||
      dependencies.run !== 'npm ci --ignore-scripts --no-audit --no-fund' ||
      runtime.run !== 'npm run build' ||
      baseline.run !== 'cargo +1.91.1 build --locked --manifest-path native/authority-service/Cargo.toml --bin jdc-authority-scm --bin jdc-authority-scm-issued-client' ||
      custody.run !== 'cargo +1.91.1 build --locked --examples --manifest-path native/authority-store/Cargo.toml') {
    reject('isolated storage toolchain or source custody changed');
  }
  // Check complete commands, not marker substrings that could be preceded
  // by exit 0 or followed by a suppressed native error.
  const cargo = 'cargo +1.91.1 ';
  const feature = ' --locked --features scm-storage-proof --manifest-path native/authority-service/Cargo.toml';
  const binary = ' --bin jdc-authority-scm-issued-proof';
  const checkExit = 'if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }';
  const expectedNative = [
    "$ErrorActionPreference = 'Stop'",
    cargo + 'clippy' + feature + ' --lib' + binary + ' -- -D warnings',
    checkExit,
    cargo + 'test' + feature + ' --lib' + binary,
    checkExit,
    cargo + 'build' + feature + binary + ' --example managed_policy_fixture',
    checkExit,
    '',
  ].join('\n');
  const expectedAcceptance = [
    "$ErrorActionPreference = 'Stop'",
    '$result = @(pwsh -NoProfile -File test/security/t011-windows-storage-domain-acceptance.ps1 -ScmStorageOnly)',
    '$code = $LASTEXITCODE',
    '$result | Write-Output',
    'if ($code -ne 0) { exit $code }',
    "if ($result -cnotcontains 'T011_WINDOWS_SCM_ADMITTED_SDK_MUTATIONS_PASS_NONRELEASE' -or",
    "    $result -cnotcontains 'T011_WINDOWS_SCM_ADMITTED_SDK_CANCEL_REPLAY_PASS_NONRELEASE' -or",
    "    $result -cnotcontains 'T011_WINDOWS_SCM_ADMITTED_OUTSIDE_INTEGRITY_PASS_NONRELEASE' -or",
    "    $result -cnotcontains 'T011_WINDOWS_REVOKED_MUTATION_ADMISSION_DENIED_NONRELEASE') {",
    "  throw 'E_STORAGE_SCM_ADMITTED_VERDICT_MISSING'",
    '}',
    '',
  ].join('\n');
  if (native.shell !== 'pwsh' || acceptance.shell !== 'pwsh' ||
      native.run !== expectedNative || acceptance.run !== expectedAcceptance) {
    reject('mandatory isolated storage acceptance changed');
  }
}

// The interactive SCM proof is an independent nonshipping job. It may
// neither export artifacts nor influence the reviewed producer.
function validateIsolatedInteractionJob(job) {
  const keys = ['name', 'runs-on', 'steps', 'timeout-minutes'];
  if (Object.keys(job).sort().join(',') !== keys.join(',') ||
      job['runs-on'] !== 'windows-2025' || job['timeout-minutes'] !== 20 ||
      !Array.isArray(job.steps)) {
    reject('isolated interaction job boundary changed');
  }
  const ids = ['scm_interaction_checkout', 'scm_interaction_rust',
    'scm_interaction_dotnet', 'scm_interaction_build',
    'windows_scm_operator_account_acceptance', 'scm_interaction_node',
    'scm_interaction_dependencies', 'scm_interaction_runtime', 'scm_interaction_host_build',
    'windows_scm_interaction_host_acceptance', 'scm_interaction_publish', 'windows_scm_interaction_acceptance'];
  if (job.steps.map(step => step.id).join(',') !== ids.join(',')) {
    reject('isolated interaction step inventory changed');
  }
  const [checkout, rust, dotnet, build, operator, node, dependencies, runtime, hostBuild,
    hostAcceptance, publish, acceptance] = job.steps;
  for (const step of job.steps) {
    const allowed = step === checkout || step === dotnet || step === node
      ? ['id', 'name', 'uses', 'with']
      : step === publish
        ? ['id', 'name', 'run', 'shell', 'working-directory']
        : ['id', 'name', 'run', 'shell'];
    if (Object.keys(step).some(key => !allowed.includes(key))) {
      reject('isolated interaction step configuration changed');
    }
  }
  const exactRef = '$' + '{{ github.event.pull_request.head.sha || github.sha }}';
  if (checkout.uses !== 'actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803' ||
      checkout.with?.ref !== exactRef || checkout.with?.['persist-credentials'] !== false ||
      Object.keys(checkout.with).length !== 2 ||
      dotnet.uses !== 'actions/setup-dotnet@a98b56852c35b8e3190ac28c8c2271da59106c68' ||
      dotnet.with?.['global-json-file'] !== 'companion/windows-ui/global.json' ||
      Object.keys(dotnet.with).length !== 1 ||
      node.uses !== 'actions/setup-node@249970729cb0ef3589644e2896645e5dc5ba9c38' ||
      node.with?.['node-version'] !== 24 || node.with?.['package-manager-cache'] !== false ||
      Object.keys(node.with).length !== 2 ||
      dependencies.run !== 'npm ci --ignore-scripts --no-audit --no-fund' ||
      runtime.run !== 'npm run build' ||
      hostBuild.run !== 'cargo +1.91.1 build --locked --manifest-path native/authority-service/Cargo.toml --bin rdc-interaction-host' ||
      rust.run !== 'rustup toolchain install 1.91.1 --profile minimal --component clippy' ||
      rust.shell !== undefined) {
    reject('isolated interaction toolchain or source custody changed');
  }
  const cargo = 'cargo +1.91.1 ';
  const base = ' --locked --manifest-path native/authority-service/Cargo.toml';
  const checkExit = 'if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }';
  const expectedBuild = [
    "$ErrorActionPreference = 'Stop'",
    cargo + 'clippy' + base + ' --all-targets --features scm-interaction-proof -- -D warnings',
    checkExit,
    cargo + 'test' + base + ' --features scm-interaction-proof --lib windows_interaction',
    checkExit,
    cargo + 'build' + base + ' --features scm-interaction-proof --bin jdc-interaction-scm-proof',
    checkExit,
    '',
  ].join('\n');
  const expectedOperator = [
    "$ErrorActionPreference = 'Stop'",
    '$result = @(pwsh -NoProfile -File test/security/t011-windows-operator-account-acceptance.ps1)',
    '$code = $LASTEXITCODE',
    '$result | Write-Output',
    'if ($code -ne 0) { exit $code }',
    "if ($result -cnotcontains 'T011_WINDOWS_OPERATOR_DISTINCT_ACCOUNT_PASS_NONRELEASE' -or",
    "    $result -cnotcontains 'T011_WINDOWS_OPERATOR_ACCOUNT_CLEANUP_PASS_NONRELEASE') {",
    "  throw 'E_OPERATOR_ACCOUNT_ACCEPTANCE_VERDICT_MISSING'",
    '}',
    '$rollback = @(pwsh -NoProfile -File test/security/t011-windows-operator-account-acceptance.ps1 -RollbackAfterRegistration)',
    '$code = $LASTEXITCODE',
    '$rollback | Write-Output',
    'if ($code -ne 0) { exit $code }',
    "if ($rollback -cnotcontains 'T011_WINDOWS_OPERATOR_REGISTRATION_ROLLBACK_PASS_NONRELEASE' -or",
    "    $rollback -cnotcontains 'T011_WINDOWS_OPERATOR_ACCOUNT_CLEANUP_PASS_NONRELEASE') {",
    "  throw 'E_OPERATOR_ACCOUNT_ROLLBACK_VERDICT_MISSING'",
    '}',
    '',
  ].join('\n');
  const expectedHostAcceptance = [
    "$ErrorActionPreference = 'Stop'",
    '$result = @(pwsh -NoProfile -File test/security/t011-windows-interaction-host-acceptance.ps1)',
    '$code = $LASTEXITCODE',
    '$result | Write-Output',
    'if ($code -ne 0) { exit $code }',
    "if ($result -cnotcontains 'T011_WINDOWS_RESTRICTED_INTERACTION_HOST_PASS_NONRELEASE' -or",
    "    $result -cnotcontains 'T011_WINDOWS_RESTRICTED_INTERACTION_HOST_CLEANUP_PASS_NONRELEASE') {",
    "  throw 'E_RESTRICTED_INTERACTION_HOST_VERDICT_MISSING'",
    '}',
    '',
  ].join('\n');
  const expectedPublish = [
    "$ErrorActionPreference = 'Stop'",
    'foreach ($item in @(',
    "  @{Name='RDesktopCommander.InteractionWorker'; Output='scm-worker-publish'},",
    "  @{Name='RDesktopCommander.InteractionFixture'; Output='scm-fixture-publish'}",
    ')) {',
    "  $project = Join-Path $item.Name ($item.Name + '.csproj')",
    '  dotnet restore $project --locked-mode',
    '  ' + checkExit,
    "  $out = Join-Path $item.Name ('obj/' + $item.Output)",
    '  dotnet publish $project -c Release --no-restore -o $out',
    '  ' + checkExit,
    '}',
    '',
  ].join('\n');
  const expectedAcceptance = [
    "$ErrorActionPreference = 'Stop'",
    '$result = @(pwsh -NoProfile -File test/security/t011-windows-interaction-scm-acceptance.ps1)',
    '$code = $LASTEXITCODE',
    '$result | Write-Output',
    'if ($code -ne 0) { exit $code }',
    "if ($result -cnotcontains 'T011_WINDOWS_SCM_INTERACTION_ACTUAL_EFFECT_PASS_NONRELEASE' -or",
    "    $result -cnotcontains 'T011_WINDOWS_SCM_INTERACTION_CLEANUP_PASS_NONRELEASE') {",
    "  throw 'E_INTERACTION_SCM_ACCEPTANCE_VERDICT_MISSING'",
    '}',
    '',
  ].join('\n');
  if (build.shell !== 'pwsh' || operator.shell !== 'pwsh' || publish.shell !== 'pwsh' || acceptance.shell !== 'pwsh' ||
      publish['working-directory'] !== 'companion/windows-ui' ||
      hostAcceptance.shell !== 'pwsh' || hostAcceptance.run !== expectedHostAcceptance ||
      build.run !== expectedBuild || operator.run !== expectedOperator || publish.run !== expectedPublish ||
      acceptance.run !== expectedAcceptance) {
    reject('mandatory isolated interaction acceptance changed');
  }
}

/**
 * Validate the reviewed artifact upload surface, not general CI secrecy.
 * Never parse/execute shell, expand globs, or infer approved paths.
 */
export function validateNativeArtifactPolicy(workflow) {
  const perms = workflow?.permissions;
  if (!perms || Object.keys(perms).length !== 1 || perms.contents !== 'read') {
    reject('workflow permissions must be contents:read only');
  }
  const jobs = workflow?.jobs;
  if (!jobs || Object.keys(jobs).length !== 3 || !jobs['native-probe'] ||
      !jobs['scm-storage-nonrelease'] || !jobs['scm-interaction-nonrelease']) {
    reject('unexpected workflow job');
  }
  validateIsolatedStorageJob(jobs['scm-storage-nonrelease']);
  validateIsolatedInteractionJob(jobs['scm-interaction-nonrelease']);
  const job = jobs['native-probe'];
  if (job.needs !== undefined) {
    reject('artifact producer must not depend on isolated research');
  }
  if (job.permissions !== undefined || !Array.isArray(job.steps)) {
    reject('job permission escalation or missing steps');
  }
  const uploads = job.steps.filter((step) =>
    typeof step?.uses === 'string' &&
    step.uses.startsWith('actions/upload-artifact@'));
  if (uploads.length !== 1) {
    reject('requires exactly one approved upload step');
  }
  const item = uploads[0];
  if (item.uses !== 'actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02') {
    reject('unexpected upload action revision');
  }
  const conf = item.with;
  if (!conf || typeof conf.path !== 'string' ||
      conf['retention-days'] !== 1 ||
      conf['if-no-files-found'] !== 'error' ||
      conf['compression-level'] !== 0) {
    reject('upload settings changed');
  }
  const name = 'UNPUBLISHED-t011-capability-probe-' + '$' + '{{ matrix.target }}';
  if (conf.name !== name) {
    reject('unexpected artifact identity');
  }
  const paths = conf.path.split(/\r?\n/).map((value) => value.trim()).filter(Boolean);
  if (paths.length !== ALLOWED.size ||
      new Set(paths).size !== ALLOWED.size ||
      paths.some((value) => !ALLOWED.has(value))) {
    reject('unapproved upload path');
  }
  return true;
}
