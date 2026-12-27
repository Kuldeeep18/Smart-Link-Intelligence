import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';

const SCRIPT_PATH = path.resolve(
  import.meta.dirname,
  '..',
  'static',
  'js',
  'link_analytics_csv_export.js',
);
const SCRIPT_SOURCE = fs.readFileSync(SCRIPT_PATH, 'utf8');

function createMockElement(tagName = 'div') {
  const el = {
    tagName: tagName.toUpperCase(),
    className: '',
    disabled: false,
    dataset: {},
    style: {},
    attrs: {},
    childNodes: [],
    parentNode: null,
    clicked: false,
    _textContent: '',
    get textContent() {
      if (this.childNodes.length > 0) {
        return this.childNodes
          .map((child) => (typeof child === 'string' ? child : child.textContent || ''))
          .join('');
      }
      return this._textContent;
    },
    set textContent(val) {
      this._textContent = String(val);
      this.childNodes = [];
    },
    setAttribute(name, value) {
      this.attrs[name] = String(value);
    },
    getAttribute(name) {
      return this.attrs[name] ?? null;
    },
    removeAttribute(name) {
      delete this.attrs[name];
    },
    appendChild(child) {
      if (child && typeof child === 'object') {
        child.parentNode = this;
      }
      this.childNodes.push(child);
      return child;
    },
    removeChild(child) {
      const idx = this.childNodes.indexOf(child);
      if (idx !== -1) {
        this.childNodes.splice(idx, 1);
      }
      if (child && typeof child === 'object') {
        child.parentNode = null;
      }
      return child;
    },
    replaceChildren(...nodes) {
      this.childNodes = [];
      for (const node of nodes) {
        this.appendChild(node);
      }
    },
    addEventListener() {},
    click() {
      this.clicked = true;
    },
    closest(selector) {
      if (
        selector === '.export-link-analytics-csv-btn' &&
        this.className.split(/\s+/).includes('export-link-analytics-csv-btn')
      ) {
        return this;
      }
      return null;
    },
  };
  return el;
}

function createHarness(fetchImpl) {
  const listeners = {};
  const toasts = [];
  const createdAnchors = [];
  const createdBlobs = [];
  const revokedUrls = [];
  const fetchCalls = [];
  const body = createMockElement('body');

  const sandbox = {
    console,
    encodeURIComponent,
    document: {
      body,
      addEventListener(type, fn) {
        listeners[type] = listeners[type] || [];
        listeners[type].push(fn);
      },
      createElement(tag) {
        const el = createMockElement(tag);
        if (tag === 'a') createdAnchors.push(el);
        return el;
      },
      createTextNode(text) {
        return { textContent: String(text), parentNode: null };
      },
    },
    window: {
      fetch: async (url, options) => {
        fetchCalls.push({ url, options });
        return fetchImpl(url, options);
      },
      Blob: class MockBlob {
        constructor(parts, options) {
          this.parts = parts;
          this.text = parts.join('');
          this.options = options;
          createdBlobs.push(this);
        }
      },
      URL: {
        createObjectURL: () => 'blob:link-analytics-csv',
        revokeObjectURL: (url) => revokedUrls.push(url),
      },
      setTimeout: (fn) => {
        fn();
        return 1;
      },
      showToast: (message, type) => {
        toasts.push({ message, type });
      },
    },
  };

  vm.runInNewContext(SCRIPT_SOURCE, sandbox);

  function dispatchClick(target) {
    let defaultPrevented = false;
    const event = {
      target,
      preventDefault() {
        defaultPrevented = true;
      },
    };
    for (const handler of listeners.click || []) {
      handler(event);
    }
    return { defaultPrevented };
  }

  return {
    api: sandbox.window.LinkAnalyticsCsvExport,
    dispatchClick,
    toasts,
    createdAnchors,
    createdBlobs,
    revokedUrls,
    fetchCalls,
  };
}

function createExportButton({ code = 'demo-123', url = '/api/links/demo-123/export-csv', label = 'Export CSV' } = {}) {
  const btn = createMockElement('button');
  btn.className = 'btn btn-outline-secondary export-link-analytics-csv-btn';
  btn.dataset = { exportCode: code, exportUrl: url };
  const icon = createMockElement('i');
  icon.className = 'bi bi-download';
  const span = createMockElement('span');
  span.textContent = label;
  btn.appendChild(icon);
  btn.appendChild(span);
  return btn;
}

test('clicking Export CSV button calls endpoint and downloads CSV with server filename', async () => {
  const csvBody = 'Timestamp,Referrer,User Agent,Browser,OS,Country\r\n2026-06-15T10:00:00,Google,UA,Chrome,Linux,India\r\n';
  const harness = createHarness(async () => ({
    ok: true,
    status: 200,
    headers: new Map([
      ['Content-Type', 'text/csv; charset=utf-8'],
      ['Content-Disposition', 'attachment; filename="link-analytics-demo-123.csv"'],
    ]),
    text: async () => csvBody,
  }));

  const btn = createExportButton();
  const { defaultPrevented } = harness.dispatchClick(btn);
  assert.equal(defaultPrevented, true);

  // Wait for async click handler microtasks
  await new Promise((resolve) => setImmediate(resolve));

  assert.equal(harness.fetchCalls.length, 1);
  assert.equal(harness.fetchCalls[0].url, '/api/links/demo-123/export-csv');
  assert.equal(harness.fetchCalls[0].options.method, 'GET');
  assert.equal(harness.fetchCalls[0].options.credentials, 'same-origin');

  assert.equal(harness.createdBlobs.length, 1);
  assert.equal(harness.createdBlobs[0].text, csvBody);
  assert.equal(harness.createdAnchors.length, 1);
  assert.equal(harness.createdAnchors[0].href, 'blob:link-analytics-csv');
  assert.equal(harness.createdAnchors[0].getAttribute('download'), 'link-analytics-demo-123.csv');
  assert.equal(harness.createdAnchors[0].clicked, true);
  assert.equal(harness.createdAnchors[0].parentNode, null);
  assert.deepEqual(harness.revokedUrls, ['blob:link-analytics-csv']);
  assert.equal(btn.disabled, false);
  assert.equal(btn.getAttribute('aria-busy'), null);
  assert.equal(btn.textContent, 'Export CSV');
  assert.deepEqual(harness.toasts, [{ message: 'Exported link-analytics-demo-123.csv', type: 'success' }]);
});

test('shows loading state and prevents duplicate requests while an export is in flight', async () => {
  let resolveFetch;
  const pendingFetch = new Promise((resolve) => {
    resolveFetch = resolve;
  });
  const harness = createHarness(() => pendingFetch);

  const btn = createExportButton({ code: 'busy-code', url: '/api/links/busy-code/export-csv' });

  const firstRun = harness.api.exportLinkAnalyticsCsv(btn);

  // While active: button is disabled, aria-busy, and shows Exporting...
  assert.equal(btn.disabled, true);
  assert.equal(btn.getAttribute('aria-busy'), 'true');
  assert.equal(btn.dataset.exporting, 'true');
  assert.ok(btn.textContent.includes('Exporting...'));

  // Second click while active must be ignored without firing a second fetch
  const duplicateRun = await harness.api.exportLinkAnalyticsCsv(btn);
  assert.equal(duplicateRun.ok, false);
  assert.equal(duplicateRun.skipped, true);
  assert.equal(harness.fetchCalls.length, 1);

  resolveFetch({
    ok: true,
    status: 200,
    headers: new Map([['Content-Type', 'text/csv; charset=utf-8']]),
    text: async () => 'Timestamp,Referrer,User Agent,Browser,OS,Country\r\n',
  });

  const firstResult = await firstRun;
  assert.equal(firstResult.ok, true);
  assert.equal(firstResult.filename, 'link-analytics-busy-code.csv');
  assert.equal(btn.disabled, false);
  assert.equal(btn.getAttribute('aria-busy'), null);
  assert.equal(btn.dataset.exporting, undefined);
  assert.equal(btn.textContent, 'Export CSV');
});

test('handles API HTTP errors and network failures gracefully without breaking button state', async () => {
  const errorHarness = createHarness(async () => ({
    ok: false,
    status: 403,
    headers: new Map([['Content-Type', 'application/json']]),
    json: async () => ({ error: 'Forbidden' }),
  }));

  const btn1 = createExportButton({ code: 'other-link', url: '/api/links/other-link/export-csv' });
  const res1 = await errorHarness.api.exportLinkAnalyticsCsv(btn1);
  assert.equal(res1.ok, false);
  assert.equal(res1.status, 403);
  assert.equal(btn1.disabled, false);
  assert.equal(btn1.textContent, 'Export CSV');
  assert.equal(errorHarness.createdAnchors.length, 0);
  assert.deepEqual(errorHarness.toasts, [{ message: 'Forbidden', type: 'danger' }]);

  const networkHarness = createHarness(async () => {
    throw new Error('offline');
  });
  const btn2 = createExportButton({ code: 'net-fail', url: '/api/links/net-fail/export-csv' });
  const res2 = await networkHarness.api.exportLinkAnalyticsCsv(btn2);
  assert.equal(res2.ok, false);
  assert.equal(btn2.disabled, false);
  assert.equal(btn2.textContent, 'Export CSV');
  assert.equal(networkHarness.toasts[0].type, 'danger');
  assert.ok(networkHarness.toasts[0].message.includes('Network error'));
});

test('rejects unexpected non-CSV responses instead of saving HTML as CSV', async () => {
  const harness = createHarness(async () => ({
    ok: true,
    status: 200,
    headers: new Map([['Content-Type', 'text/html; charset=utf-8']]),
    text: async () => '<html>Login</html>',
  }));

  const btn = createExportButton();
  const result = await harness.api.exportLinkAnalyticsCsv(btn);
  assert.equal(result.ok, false);
  assert.equal(harness.createdAnchors.length, 0);
  assert.equal(harness.toasts[0].type, 'danger');
  assert.equal(btn.disabled, false);
});
