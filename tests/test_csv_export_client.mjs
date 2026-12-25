import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';

const MAIN_JS_PATH = path.resolve(import.meta.dirname, '..', 'static', 'js', 'main.js');
const MAIN_JS_SOURCE = fs.readFileSync(MAIN_JS_PATH, 'utf8');

function runExport(analyticsData) {
  let domReady = null;
  const timeouts = [];
  const links = [];
  let blobText = '';
  let removed = false;

  function Chart() {}
  Chart.defaults = { font: {} };

  const sandbox = {
    console,
    Chart,
    Blob: class MockBlob {
      constructor(parts) {
        blobText = parts.join('');
      }
    },
    URL: {
      createObjectURL: () => 'blob:mock-csv',
      revokeObjectURL: (url) => timeouts.push(['revoked', url]),
    },
    document: {
      addEventListener: (event, cb) => {
        if (event === 'DOMContentLoaded') domReady = cb;
      },
      getElementById: () => null,
      querySelectorAll: () => [],
      createElement: () => {
        const el = {
          attrs: {},
          setAttribute(key, value) {
            this.attrs[key] = value;
          },
          click() {
            this.clicked = true;
          },
        };
        links.push(el);
        return el;
      },
      body: {
        appendChild() {},
        removeChild() {
          removed = true;
        },
      },
    },
    window: {
      analyticsData,
      setTimeout: (fn, ms) => {
        timeouts.push(['scheduled', ms]);
        fn();
      },
    },
  };

  vm.runInNewContext(MAIN_JS_SOURCE, sandbox);
  domReady();
  sandbox.window.exportToCSV();
  return { blobText, link: links[0], removed, timeouts };
}

test('sanitizes formula prefixes across whitespace variants and lone control chars', () => {
  const { blobText } = runExport({
    intent: { curious: 1, interested: 0, engaged: 0 },
    quality: { human: 1, suspicious: 0 },
    region: [
      { location: '=SUM(1,2)', count: 1 },
      { location: '\n=cmd', count: 2 },
      { location: '\u00a0+1+1', count: 3 },
      { location: '\v-cmd', count: 4 },
      { location: '\f@SUM(A1)', count: 5 },
      { location: '\t', count: 6 },
      { location: '\r', count: 7 },
    ],
  });

  assert.ok(blobText.includes('Continent,"\'=SUM(1,2)",1'));
  assert.ok(blobText.includes('Continent,"\'\n=cmd",2'));
  assert.ok(blobText.includes("Continent,'\u00a0+1+1,3"));
  assert.ok(blobText.includes("Continent,'\v-cmd,4"));
  assert.ok(blobText.includes("Continent,'\f@SUM(A1),5"));
  assert.ok(blobText.includes("Continent,'\t,6"));
  assert.ok(blobText.includes('Continent,"\'\r",7'));
});

test('handles RFC 4180 quoting, missing city names, UTC hours, and Blob cleanup', () => {
  const { blobText, link, removed, timeouts } = runExport({
    intent: { curious: 2, interested: 1, engaged: 0 },
    quality: { human: 2, suspicious: 1 },
    country: [{ country: 'United States', count: 3 }],
    cities: [
      { city: null, country: 'India', count: 2 },
      { city: 'New Delhi', country: 'India', count: 1 },
    ],
    device: [{ device: 'Mobile, "Pro"', count: 3 }],
    isp: [{ provider: 'ISP #1 % ok', count: 3 }],
    hourly: [{ hour: 18, count: 3 }],
    daily: [{ day: 'Sat', count: 3 }],
  });

  assert.ok(blobText.includes('Country,United States,3'));
  assert.ok(!blobText.includes('null, India'));
  assert.ok(blobText.includes('City,India,2'));
  assert.ok(blobText.includes('City,"New Delhi, India",1'));
  assert.ok(blobText.includes('Device,"Mobile, ""Pro""",3'));
  assert.ok(blobText.includes('ISP,ISP #1 % ok,3'));
  assert.ok(blobText.includes('Hourly (UTC),18:00,3'));
  assert.equal(link.attrs.href, 'blob:mock-csv');
  assert.equal(link.attrs.download, 'analytics_report.csv');
  assert.equal(link.clicked, true);
  assert.equal(removed, true);
  assert.deepEqual(timeouts, [
    ['scheduled', 1000],
    ['revoked', 'blob:mock-csv'],
  ]);
});
