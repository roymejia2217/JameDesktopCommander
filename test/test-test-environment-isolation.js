import assert from 'node:assert/strict';
import { test } from 'node:test';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';

test('test preloader never reuses a previous process config or overrides an explicit shared root', () => {
    const root = mkdtempSync(join(tmpdir(), 'rdc-test-isolation-'));
    try {
        const env = { ...process.env, DESKTOP_COMMANDER_TEST_CONFIG_ROOT: root };
        delete env.NODE_TEST_CONTEXT;
        delete env.DESKTOP_COMMANDER_CONFIG_DIR;
        delete env.DESKTOP_COMMANDER_TEST_GENERATED_CONFIG_DIR;
        const run = spawnSync(process.execPath, ['--input-type=module', '-e', `
            import assert from 'node:assert/strict';
            import { mkdirSync, writeFileSync, existsSync } from 'node:fs';
            import { join } from 'node:path';
            const old = join(process.env.DESKTOP_COMMANDER_TEST_CONFIG_ROOT, String(process.pid));
            mkdirSync(old, { recursive: true });
            writeFileSync(join(old, 'config.json'), '{"allowedDirectories":["stale"]}');
            await import('./test/setup-test-environment.js');
            const current = process.env.DESKTOP_COMMANDER_CONFIG_DIR;
            assert.notEqual(current, old);
            assert.ok(!existsSync(join(current, 'config.json')));
            const explicit = join(process.env.DESKTOP_COMMANDER_TEST_CONFIG_ROOT, 'explicit');
            process.env.DESKTOP_COMMANDER_CONFIG_DIR = explicit;
            await import('./test/setup-test-environment.js?explicit');
            assert.equal(process.env.DESKTOP_COMMANDER_CONFIG_DIR, explicit);
        `], { env, encoding: 'utf8', timeout: 15000, windowsHide: true });
        assert.equal(run.error, undefined);
        assert.equal(run.status, 0, run.stderr);
    } finally {
        rmSync(root, { recursive: true, force: true });
    }
});
