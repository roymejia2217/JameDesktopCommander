import test from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { once } from 'node:events';
import { startOwnedBrowserSession } from '../../dist/security/owned-browser-session.js';
import { createManagedJdcServerFactory } from '../../dist/server.js';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';

test('owned Playwright session drives actual browser controls without ambient profiles', { timeout: 60000 }, async () => {
  const host = createServer((req, res) => {
    if (req.url === '/same-origin-redirect') {
      res.writeHead(302, { Location: '/' });
      res.end();
      return;
    }
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    res.end(`<!doctype html><title>RDC browser fixture</title>
      <label for="name">Fixture name</label><input id="name">
      <label for="secret">Fixture protected</label><input type="password" id="secret">
      <label for="choice">Fixture choice</label><select id="choice"><option value="a">A</option><option value="b">B</option></select>
      <label for="check">Fixture checkbox</label><input id="check" type="checkbox">
      <output id="checked">Unchecked</output>
      <button id="go">Fixture submit</button><output id="result">Not submitted</output>
      <script>document.querySelector('#go').addEventListener('click',()=>document.querySelector('#result').textContent=document.querySelector('#name').value+' '+document.querySelector('#choice').value);document.querySelector('#name').addEventListener('keydown',e=>{if(e.key==='Enter')document.querySelector('#go').click()});document.querySelector('#check').addEventListener('change',e=>document.querySelector('#checked').textContent=e.target.checked?'Checked':'Unchecked')</script>`);
  });
  host.listen(0, '127.0.0.1');
  await once(host, 'listening');
  const origin = 'http://127.0.0.1:' + host.address().port;
  let owner, client, server;
  try {
    const channel = process.env.JDC_BROWSER_ACCEPTANCE_CHANNEL;
    assert.ok(channel === undefined || channel === 'chrome' || channel === 'msedge');
    owner = await startOwnedBrowserSession({ origin, channel });
    server = createManagedJdcServerFactory({ managedBrowser: owner.execute })();
    const [a, b] = InMemoryTransport.createLinkedPair();
    client = new Client({ name: 'rdc-browser-fixture', version: '1' });
    await server.connect(a);
    await client.connect(b);
    assert.deepEqual((await client.listTools()).tools.map(tool => tool.name).sort(), ['browser_inspect', 'browser_interact', 'browser_navigate']);
    assert.ok((await client.callTool({ name: 'start_process', arguments: { command: 'echo fixture' } })).isError);
    const run = async request => {
      const { method, ...args } = request;
      const name = { inspect: 'browser_inspect', act: 'browser_interact', navigate: 'browser_navigate' }[method];
      const result = await client.callTool({ name, arguments: args });
      return result.structuredContent;
    };
    assert.equal((await run({ method: 'navigate', url: origin + '/same-origin-redirect' })).status, 'applied');
    async function act(name, kind, value) {
      const snapshot = await run({ method: 'inspect' });
      assert.equal(snapshot.status, 'snapshot');
      const element = snapshot.elements.find(element => element.name === name);
      assert.ok(element, name);
      const request = { method: 'act', snapshotId: snapshot.snapshotId, elementId: element.id, kind, ...(value === undefined ? {} : { value }) };
      const result = await run(request);
      return { result, request };
    }
    const denied = await act('Fixture protected', 'fill', 'fixture-secret');
    assert.equal(denied.result.status, 'denied');
    const filled = await act('Fixture name', 'fill', 'RDC');
    assert.equal(filled.result.status, 'applied');
    assert.equal((await run(filled.request)).status, 'staleSnapshot');
    assert.equal((await act('Fixture choice', 'select', 'b')).result.status, 'applied');
    assert.equal((await act('Fixture name', 'press', 'Enter')).result.status, 'applied');
    let snapshot = await run({ method: 'inspect' });
    assert.match(snapshot.text, /RDC b/);
    assert.equal((await act('Fixture name', 'fill', 'RDC click')).result.status, 'applied');
    assert.equal((await act('Fixture submit', 'click')).result.status, 'applied');
    assert.match((await run({ method: 'inspect' })).text, /RDC click b/);
    assert.equal((await act('Fixture checkbox', 'check')).result.status, 'applied');
    assert.match((await run({ method: 'inspect' })).text, /Checked/);
    assert.equal((await act('Fixture checkbox', 'uncheck')).result.status, 'applied');
    assert.match((await run({ method: 'inspect' })).text, /Unchecked/);
    assert.equal((await act('Fixture name', 'press', 'Control+L')).result.status, 'unsupported');
    assert.equal((await run({ method: 'navigate', url: 'file:///C:/Windows/win.ini' })).status, 'denied');
    assert.equal((await run({ method: 'navigate', url: 'http://127.0.0.1:1/' })).status, 'denied');
    snapshot = await run({ method: 'inspect' });
    assert.match(snapshot.text, /RDC click b/);
    assert.ok(!JSON.stringify(snapshot).includes('fixture-secret'));
  } finally {
    await client?.close();
    await server?.close();
    await owner?.close();
    await new Promise(resolve => host.close(resolve));
  }
});

test('unowned popup navigation is blocked before HTTP delivery, including redirect endpoints', { timeout: 60000 }, async () => {
  let popupHits = 0;
  let foreignHits = 0;
  const foreign = createServer((_req, res) => { foreignHits++; res.end('foreign'); });
  foreign.listen(0, '127.0.0.1');
  await once(foreign, 'listening');
  const host = createServer((req, res) => {
    if (req.url === '/popup-hop') {
      popupHits++;
      res.writeHead(302, { Location: 'http://127.0.0.1:' + foreign.address().port + '/' });
      res.end();
      return;
    }
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    res.end('<!doctype html><button onclick="window.open(\'/popup-hop\',\'_blank\')">Open popup</button>');
  });
  host.listen(0, '127.0.0.1');
  await once(host, 'listening');
  let owner;
  const signal = new AbortController().signal;
  try {
    const origin = 'http://127.0.0.1:' + host.address().port;
    owner = await startOwnedBrowserSession({ origin, channel: process.env.JDC_BROWSER_ACCEPTANCE_CHANNEL });
    assert.equal((await owner.execute({ method: 'navigate', url: origin }, signal)).status, 'applied');
    const snapshot = await owner.execute({ method: 'inspect' }, signal);
    assert.equal(snapshot.status, 'snapshot');
    const button = snapshot.elements.find(element => element.name === 'Open popup');
    assert.ok(button);
    await owner.execute({ method: 'act', snapshotId: snapshot.snapshotId, elementId: button.id, kind: 'click' }, signal);
    await owner.close();
    assert.equal(popupHits, 0, 'An unowned page must not initiate even same-origin HTTP requests');
    assert.equal(foreignHits, 0, 'An unowned page must not follow a foreign redirect');
  } finally {
    await owner?.close();
    await Promise.all([host, foreign].map(server => new Promise(resolve => server.close(resolve))));
  }
});

for (const chained of [false, true]) test('foreign ' + (chained ? 'chained ' : '') + 'redirect is blocked before HTTP delivery', { timeout: 60000 }, async () => {
  let outsideHits = 0;
  const outside = createServer((_req, res) => {
    outsideHits++;
    res.end('<!doctype html><title>Foreign fixture</title><button>Not admitted</button>');
  });
  const admitted = createServer((req, res) => {
    const location = chained && req.url === '/' ? '/hop' : 'http://127.0.0.1:' + outside.address().port + '/';
    res.writeHead(302, { Location: location });
    res.end();
  });
  outside.listen(0, '127.0.0.1');
  await once(outside, 'listening');
  admitted.listen(0, '127.0.0.1');
  await once(admitted, 'listening');
  let owner;
  const signal = new AbortController().signal;
  try {
    const origin = 'http://127.0.0.1:' + admitted.address().port;
    const channel = process.env.JDC_BROWSER_ACCEPTANCE_CHANNEL;
    assert.ok(channel === undefined || channel === 'chrome' || channel === 'msedge');
    owner = await startOwnedBrowserSession({ origin, channel });
    assert.equal((await owner.execute({ method: 'navigate', url: origin }, signal)).status, 'outcomeUnknown');
    assert.equal((await owner.execute({ method: 'inspect' }, signal)).status, 'outcomeUnknown');
    assert.equal((await owner.execute({ method: 'navigate', url: origin }, signal)).status, 'outcomeUnknown');
    // This verifies HTTP redirect delivery, not an OS network isolation boundary.
    assert.equal(outsideHits, 0, 'Foreign redirect target must never receive a request');
  } finally {
    await owner?.close();
    await Promise.all([outside, admitted].map(server => new Promise(resolve => server.close(resolve))));
  }
});
