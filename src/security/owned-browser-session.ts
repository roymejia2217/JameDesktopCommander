import { randomUUID } from 'node:crypto';
import { addAbortListener } from 'node:events';
import { chromium, type Browser, type BrowserContext, type ElementHandle, type Page } from 'playwright-core';
import { BrowserRequestSchema, type BrowserReply } from '../handlers/scoped-browser.js';

const maxElements = 300;
const actionTimeout = 7000;
const keys = new Set(['Enter', 'Tab', 'Shift+Tab', 'Escape', 'ArrowUp', 'ArrowDown', 'ArrowLeft', 'ArrowRight', 'Home', 'End', 'PageUp', 'PageDown', 'Space', 'Backspace', 'Delete']);
const selector = 'button,input:not([type=hidden]),textarea,select,a[href],[role=button],[role=link],[role=checkbox],[role=radio],[role=combobox],[role=tab],[role=menuitem]';

interface ElementState {
    tag: string;
    name: string;
    type: string;
    href: string;
    role: string;
    protected: boolean;
    disabled: boolean;
    readOnly: boolean;
    connected: boolean;
}

// Fixed projection, not a caller-supplied script. Never read input values.
function observe(node: Element): ElementState {
    const input = node instanceof HTMLInputElement ? node : null;
    const labelled = node.getAttribute('aria-labelledby')?.split(/\s+/u).map(id => document.getElementById(id)?.textContent ?? '').join(' ');
    const labels = (node instanceof HTMLInputElement || node instanceof HTMLTextAreaElement || node instanceof HTMLSelectElement)
        ? Array.from(node.labels ?? []).map(label => label.textContent ?? '').join(' ') : '';
    const name = (node.getAttribute('aria-label') || labelled || labels || node.textContent || node.getAttribute('title') || '').trim().replace(/\s+/gu, ' ').slice(0, 512);
    const autocomplete = node.getAttribute('autocomplete') ?? '';
    return {
        tag: node.tagName.toLowerCase(), name,
        type: input?.type ?? '',
        href: node instanceof HTMLAnchorElement ? node.href : '',
        role: node.getAttribute('role') ?? '',
        protected: input?.type === 'password' || input?.type === 'file' ||
            /(?:password|one-time-code|cc-)/iu.test(autocomplete),
        disabled: node.matches(':disabled') || node.getAttribute('aria-disabled') === 'true',
        readOnly: node instanceof HTMLInputElement || node instanceof HTMLTextAreaElement ? node.readOnly : false,
        connected: node.isConnected && node.ownerDocument === document,
    };
}
function identity(state: ElementState): string {
    return JSON.stringify([state.tag, state.name, state.type, state.href, state.role, state.protected]);
}
function admittedUrl(value: string, origin: string): boolean {
    try {
        const url = new URL(value);
        return (url.protocol === 'http:' || url.protocol === 'https:') && !url.username && !url.password && url.origin === origin;
    } catch { return false; }
}
type Snapshot = Extract<BrowserReply, { status: 'snapshot' }>;
type Entry = { handle: ElementHandle<SVGElement | HTMLElement>; identity: string };

/** Start a fresh, nonpersistent browser context on a launcher-approved origin.
 * Not an OS sandbox or a replacement for protected launcher provenance.
 * No CDP attachment, user profile, arbitrary selector, script or browser path
 * is accepted from an MCP request. */
export async function startOwnedBrowserSession(options: Readonly<{ origin: string; channel?: 'chrome' | 'msedge' }>) {
    const origin = new URL(options.origin).origin;
    if (options.origin !== origin || !admittedUrl(origin, origin) ||
        (options.channel !== undefined && options.channel !== 'chrome' && options.channel !== 'msedge')) {
        throw Error('E_BROWSER_SCOPE');
    }
    let browser: Browser | undefined;
    let context: BrowserContext | undefined;
    let page: Page;
    let generation = '';
    let issuedAt = 0;
    let navigation = 0;
    let entries = new Map<string, Entry>();
    let busy = false;
    let retired = false;
    let closing: Promise<void> | undefined;
    const clear = async () => {
        generation = '';
        const old = entries;
        entries = new Map();
        await Promise.allSettled([...old.values()].map(entry => entry.handle.dispose()));
    };
    const close = (): Promise<void> => closing ??= (async () => {
        retired = true;
        generation = '';
        try { await context?.close(); }
        finally { await browser?.close(); }
        entries.clear();
    })();

    try {
        browser = await chromium.launch({ channel: options.channel, headless: true, chromiumSandbox: true, timeout: 20000 });
        context = await browser.newContext({ acceptDownloads: false, serviceWorkers: 'block' });
        await context.route('**/*', route => {
            const request = route.request();
            // A popup's initial request can precede the context's page event.
            // Missing frame ownership is not evidence of an admitted page.
            let owned = false;
            try { owned = request.frame().page() === page; }
            catch { /* No independently observed frame: deny. */ }
            return owned && admittedUrl(request.url(), origin) ? route.continue() : route.abort();
        });
        await context.routeWebSocket('**/*', socket => socket.close());
        page = await context.newPage();
        // Playwright routes the initial request only. Use the Chromium
        // request-stage Fetch domain on the assigned page for redirect hops.
        // This does not replace an independently enforced OS egress policy.
        const fetchSession = await context.newCDPSession(page);
        fetchSession.on('Fetch.requestPaused', event => {
            const decision = admittedUrl(event.request.url, origin)
                ? fetchSession.send('Fetch.continueRequest', { requestId: event.requestId })
                : fetchSession.send('Fetch.failRequest', { requestId: event.requestId, errorReason: 'BlockedByClient' });
            void decision.catch(() => { void close().catch(() => {}); });
        });
        await fetchSession.send('Fetch.enable', { patterns: [{ urlPattern: '*', requestStage: 'Request' }] });
        page.setDefaultTimeout(actionTimeout);
        page.setDefaultNavigationTimeout(actionTimeout);
        context.on('page', candidate => { if (candidate !== page) void close().catch(() => {}); });
        page.on('framenavigated', frame => { if (frame === page.mainFrame()) { generation = ''; navigation++; } });
        page.on('download', download => { void download.cancel().catch(() => {}); void close().catch(() => {}); });
        page.on('dialog', dialog => { void dialog.dismiss().catch(() => {}); void close().catch(() => {}); });
        page.on('crash', () => { void close().catch(() => {}); });
    } catch (error) {
        await close();
        throw error;
    }

    async function execute(input: unknown, caller: AbortSignal): Promise<BrowserReply> {
        const signal = AbortSignal.any([caller, AbortSignal.timeout(15000)]);
        if (retired) return { status: 'outcomeUnknown' };
        const parsed = BrowserRequestSchema.safeParse(input);
        if (!parsed.success) return { status: 'invalidRequest' };
        if (signal.aborted) return { status: 'cancelled' };
        if (busy) return { status: 'busy' };
        const request = parsed.data;
        if (request.method === 'navigate' && !admittedUrl(request.url, origin)) return { status: 'denied' };
        if (request.method !== 'navigate' && !admittedUrl(page.url(), origin)) return { status: 'denied' };
        busy = true;
        const cancel = addAbortListener(signal, () => { void close().catch(() => {}); });
        try {
            if (request.method === 'navigate') {
                await clear();
                await page.goto(request.url, { waitUntil: 'domcontentloaded' });
                if (!admittedUrl(page.url(), origin) || retired || signal.aborted) throw Error('E_BROWSER_SCOPE');
                return { status: 'applied' };
            }
            if (request.method === 'inspect') {
                await clear();
                const stamp = navigation;
                const locator = page.locator(selector);
                const count = await locator.count();
                const elements: Snapshot['elements'] = [];
                for (let index = 0; index < Math.min(count, maxElements); index++) {
                    signal.throwIfAborted();
                    const handle = await locator.nth(index).elementHandle({ timeout: actionTimeout, signal });
                    const state = await handle.evaluate(observe);
                    if (!state.connected) { await handle.dispose(); continue; }
                    const id = 'e' + index;
                    entries.set(id, { handle, identity: identity(state) });
                    elements.push({ id, name: state.name, tag: state.tag, role: state.role, type: state.type, disabled: state.disabled, protected: state.protected });
                }
                const text = await page.locator('body').evaluate(node => (node as HTMLElement).innerText.slice(0, 32768));
                if (!admittedUrl(page.url(), origin) || retired || signal.aborted || stamp !== navigation) throw Error('E_BROWSER_SCOPE');
                issuedAt = performance.now();
                generation = randomUUID().replace(/-/g, '');
                return { status: 'snapshot', snapshotId: generation, url: page.url(), text, truncated: count > maxElements, elements };
            }
            if (!generation || request.snapshotId !== generation || performance.now() - issuedAt >= 30000) return { status: 'staleSnapshot' };
            const entry = entries.get(request.elementId);
            if (!entry) return { status: 'denied' };
            const state = await entry.handle.evaluate(observe);
            if (!state.connected || identity(state) !== entry.identity) return { status: 'staleSnapshot' };
            if (state.protected || state.disabled || state.href && !admittedUrl(state.href, origin)) return { status: 'denied' };
            if (request.kind === 'press' && !keys.has(request.value!)) return { status: 'unsupported' };
            if (request.kind === 'fill' && (state.readOnly || !(state.tag === 'textarea' || state.tag === 'input' && ['text','search','email','tel','url','number'].includes(state.type)))) return { status: 'unsupported' };
            if (request.kind === 'select' && state.tag !== 'select') return { status: 'unsupported' };
            if ((request.kind === 'check' || request.kind === 'uncheck') && (state.tag !== 'input' || !['checkbox','radio'].includes(state.type))) return { status: 'unsupported' };
            if (retired || signal.aborted || !admittedUrl(page.url(), origin) || generation !== request.snapshotId) throw Error('E_BROWSER_SCOPE');
            generation = ''; // consume before entering the action provider
            const target = entry.handle;
            switch (request.kind) {
                case 'click': await target.click({ timeout: actionTimeout }); break;
                case 'fill': await target.fill(request.value!, { timeout: actionTimeout }); break;
                case 'press': await target.press(request.value!, { timeout: actionTimeout }); break;
                case 'select': await target.selectOption({ value: request.value! }, { timeout: actionTimeout }); break;
                case 'check': await target.check({ timeout: actionTimeout }); break;
                case 'uncheck': await target.uncheck({ timeout: actionTimeout }); break;
                case 'scrollIntoView': await target.scrollIntoViewIfNeeded({ timeout: actionTimeout }); break;
            }
            await clear();
            if (!admittedUrl(page.url(), origin) || retired || signal.aborted) throw Error('E_BROWSER_SCOPE');
            return { status: 'applied' };
        } catch {
            await close().catch(() => {});
            return { status: 'outcomeUnknown' };
        } finally {
            cancel[Symbol.dispose]();
            busy = false;
        }
    }
    return Object.freeze({ execute, close });
}
