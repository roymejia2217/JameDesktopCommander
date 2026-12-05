import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { test } from 'node:test';
import { spawnSync } from 'node:child_process';
import { parse } from 'yaml';

const root = path.resolve(import.meta.dirname, '..');
const file = path.join(root, '.github/workflows/t011-composed-interaction-lab.yml');
const load = () => parse(fs.readFileSync(file, 'utf8'), { uniqueKeys: true });

test('composed interaction CI is reusable only, isolated, and never an ordinary public PR job', () => {
    const workflow = load();
    assert.deepEqual(Object.keys(workflow.on), ['workflow_call']);
    assert.deepEqual(workflow.permissions, { contents: 'read' });
    assert.equal(workflow.on.workflow_call.inputs.source_sha.required, true);
    const { admission, acceptance } = workflow.jobs;
    assert.equal(admission['runs-on'], 'ubuntu-24.04');
    assert.equal(admission.if, undefined);
    const gate = admission.steps[0];
    assert.equal(gate.env.CALLER_PRIVATE, '${{ github.event.repository.private }}');
    assert.equal(gate.env.CALLER_EVENT, '${{ github.event_name }}');
    assert.equal(gate.env.CALLER_REPO, '${{ github.repository }}');
    assert.match(gate.run, /test "\$CALLER_PRIVATE" = true/);
    assert.match(gate.run, /test "\$CALLER_EVENT" = workflow_dispatch/);
    assert.match(gate.run, /test "\$CALLER_REPO" != roymejia2217\/RDesktopCommander/);
    assert.equal(acceptance.needs, 'admission');
    assert.deepEqual(acceptance['runs-on'], ['self-hosted','Windows','X64','rdc-disposable-ui-lab']);
    assert.equal(acceptance.environment, 'rdc-interactive-lab');
    assert.equal(acceptance['continue-on-error'], undefined);
    assert.equal(acceptance.if, undefined);
    assert.equal(acceptance.outputs, undefined);
    const checkout = acceptance.steps.find(step => step.uses?.startsWith('actions/checkout@'));
    assert.match(checkout.uses, /^actions\/checkout@[a-f0-9]{40}$/);
    assert.equal(checkout.with.repository, 'roymejia2217/RDesktopCommander');
    assert.equal(checkout.with.ref, '${{ inputs.source_sha }}');
    assert.equal(checkout.with['persist-credentials'], false);
    assert.ok(acceptance.steps.every(step => !/upload-artifact|publish|deploy/.test(step.uses ?? '')));
    const run = acceptance.steps.at(-1);
    assert.match(run.run, /-DedicatedLabFixture/);
    for (const marker of ['T011_WINDOWS_COMPOSED_INTERACTION_EFFECT_PASS_NONRELEASE',
        'T011_WINDOWS_COMPOSED_INTERACTION_CLEANUP_PASS_NONRELEASE']) {
        assert.ok(run.run.includes(marker));
    }
    assert.match(run.run, /if \(\$code -ne 0\) \{ exit \$code \}/);
    assert.equal(run['continue-on-error'], undefined);
});

// Exercise the actual entrypoint: ordinary hosted and public PR environments
// must fail before creating any fixture account, service, or directory.
test('dedicated lab entrypoint denies non-lab execution before staging', { skip: process.platform !== 'win32' }, () => {
    const script = path.join(root, 'test/security/t011-windows-interaction-host-acceptance.ps1');
    const base = { GITHUB_ACTIONS: 'true', RUNNER_ENVIRONMENT: 'self-hosted',
        GITHUB_EVENT_NAME: 'workflow_dispatch', GITHUB_REPOSITORY: 'test/private-lab' };
    for (const change of [
        { GITHUB_ACTIONS: 'false' },
        { RUNNER_ENVIRONMENT: 'github-hosted' },
        { GITHUB_EVENT_NAME: 'pull_request' },
        { GITHUB_REPOSITORY: 'roymejia2217/RDesktopCommander' },
        { GITHUB_REPOSITORY: '' },
    ]) {
        const child = spawnSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-File', script, '-DedicatedLabFixture'], {
            env: { ...process.env, ...base, ...change }, encoding: 'utf8', timeout: 30000,
        });
        assert.ifError(child.error);
        assert.notEqual(child.status, 0);
        assert.match(child.stderr, /E_COMPOSED_DEDICATED_LAB_REQUIRED/);
        assert.doesNotMatch(child.stdout, /HOST_FIXTURE_PROTECTED_PAYLOAD_READY/);
    }
});
