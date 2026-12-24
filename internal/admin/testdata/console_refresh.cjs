const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const test = require('node:test');
const { runInNewContext } = require('node:vm');

const { page, status } = JSON.parse(readFileSync(0, 'utf8'));
const flush = () => new Promise(resolve => setImmediate(resolve));
const pollMs = 4000; // The test's AdminConfig.RefreshInterval.

function deferred() {
  let resolve;
  const promise = new Promise(r => { resolve = r; });
  return { promise, resolve };
}

// Run the scripts served by GET / in page order. Stand in only for the browser
// edges needed by the controls: DOM nodes, status fetches, and the clock.
function openConsole({ pageHtml = page, rows = [] } = {}) {
  const requests = [], timers = new Map(), nodes = new Map();
  let now = 0, timerId = 0;
  for (const id of ['pauseBtn', 'refreshNow', 'retryNow', 'generatedAt', 'updatedAgo', 'staleBanner', 'staleMsg', 'announcer', 'healthReasons', 'healthReasonsText', 'collectorFilter', 'filterCount']) {
    const markup = pageHtml.match(new RegExp(`<[^>]+ id="${id}"[^>]*>([^<]*)`));
    assert.ok(markup, `page is missing #${id}`);
    nodes.set(id, Object.assign(new EventTarget(), { textContent: markup[1], className: '', value: '', hidden: false }));
  }
  const announcements = [];
  let announcerText = nodes.get('announcer').textContent;
  Object.defineProperty(nodes.get('announcer'), 'textContent', {
    get: () => announcerText,
    set: v => {
      announcerText = String(v);
      announcements.push(announcerText);
    },
    enumerable: true,
    configurable: true,
  });
  const browser = {
    window: new EventTarget(),
    document: {
      getElementById: id => nodes.get(id) ?? null,
      querySelector: () => null,
      querySelectorAll: sel => (sel === '#tenants table tbody tr' ? rows : []),
    },
    localStorage: { getItem: () => null },
    location: { hash: '' },
    Date: class extends Date { static now() { return now; } },
    fetch(url) {
      assert.equal(url, '/api/status.json');
      const headers = deferred(), body = deferred();
      requests.push({
        sendHeaders: () => headers.resolve({ ok: true, json: () => body.promise }),
        sendBody: (generated_at, extra = {}) => body.resolve({ ...status, generated_at, ...extra }),
        fail: () => headers.resolve({ ok: false, status: 503 }),
      });
      return headers.promise;
    },
    setInterval(callback, delay) {
      timers.set(++timerId, { callback, delay, due: now + delay });
      return timerId;
    },
    clearInterval: id => timers.delete(id),
  };
  for (const [, script] of pageHtml.matchAll(/<script>([\s\S]*?)<\/script>/g)) {
    runInNewContext(script, browser);
  }
  return {
    requests,
    announcements,
    morphChildren: browser.morphChildren,
    applyFilter: browser.applyFilter,
    filterAll: browser.filterAll,
    setFilter: v => { nodes.get('collectorFilter').value = v; },
    click: id => nodes.get(id).dispatchEvent(new Event('click', { cancelable: true })),
    text: id => nodes.get(id).textContent,
    disconnected: () => nodes.get('staleBanner').className !== '',
    advance(ms) {
      const end = now + ms;
      while (now < end) {
        now++;
        for (const timer of timers.values()) {
          if (timer.due !== now) continue;
          timer.due += timer.delay;
          timer.callback();
        }
      }
    },
  };
}

async function reply(request, stamp, extra) {
  request.sendHeaders();
  request.sendBody(stamp, extra);
  await flush();
}

test('pause freezes both freshness displays', async () => {
  const ui = openConsole();
  ui.requests[0].fail();
  await flush();
  assert.ok(ui.disconnected(), 'a current failure must show the disconnect banner');
  ui.advance(1000);
  const frozen = [ui.text('updatedAgo'), ui.text('staleMsg')];
  ui.click('pauseBtn');
  ui.advance(2 * pollMs);
  assert.equal(ui.requests.length, 1, 'pause must stop automatic status requests');
  assert.deepEqual([ui.text('updatedAgo'), ui.text('staleMsg')], frozen, 'pause must freeze both freshness displays');
});

test('pause discards pending results and resume does not revive them', async () => {
  const ui = openConsole();
  await reply(ui.requests[0], 'last displayed snapshot');
  ui.advance(pollMs);
  ui.requests[1].sendHeaders();
  await flush(); // The first poll is now waiting for its response body.
  ui.advance(pollMs);
  ui.click('pauseBtn');
  ui.requests[1].sendBody('paused poll');
  await flush();
  assert.equal(ui.text('generatedAt'), 'last displayed snapshot', 'a pre-pause success must not change the paused view');
  ui.click('pauseBtn');
  ui.requests[2].fail();
  await flush();
  assert.ok(!ui.disconnected(), 'a pre-pause failure must not change the resumed view');
  await reply(ui.requests[3], 'resumed poll');
  assert.equal(ui.text('generatedAt'), 'resumed poll', 'resume must refresh immediately');
});

test('older successes and failures cannot replace a newer result', async () => {
  const ui = openConsole();
  ui.click('refreshNow');
  ui.click('refreshNow');
  await reply(ui.requests[2], 'newer snapshot');
  assert.equal(ui.text('generatedAt'), 'newer snapshot');
  ui.requests[0].fail();
  await flush();
  await reply(ui.requests[1], 'older snapshot');
  assert.equal(ui.text('generatedAt'), 'newer snapshot', 'an older response must not replace a newer snapshot');
  assert.ok(!ui.disconnected(), 'an older failure must not show a disconnect over a newer success');
});

test('manual actions work while paused and repeated toggles restore only one poll', async () => {
  const ui = openConsole();
  await reply(ui.requests[0], 'initial snapshot');
  for (const action of ['refreshNow', 'retryNow']) {
    ui.click('pauseBtn');
    const before = ui.requests.length;
    ui.click(action);
    assert.equal(ui.requests.length, before + 1);
    await reply(ui.requests[before], action);
    assert.equal(ui.text('generatedAt'), action, 'an explicit refresh must still render while paused');
    const frozen = ui.text('updatedAgo');
    ui.advance(2 * pollMs);
    assert.equal(ui.text('updatedAgo'), frozen, 'a manual refresh must not restart the freshness timer');
    assert.equal(ui.requests.length, before + 1, 'a manual refresh must not restart polling');
    ui.click('pauseBtn');
    await reply(ui.requests[before + 1], 'resumed poll');
    ui.advance(1000);
    const ticking = ui.text('updatedAgo');
    ui.advance(pollMs - 1000);
    assert.equal(ui.requests.length, before + 3, 'resume must restore exactly one scheduled poll');
    assert.notEqual(ui.text('updatedAgo'), ticking, 'resume must restore freshness updates');
  }
});

test('disconnect and reconnect announce once without repeating on freshness ticks', async () => {
  const ui = openConsole();
  await reply(ui.requests[0], 'initial');
  assert.deepEqual(ui.announcements, []);

  ui.advance(pollMs);
  ui.requests[1].fail();
  await flush();
  assert.deepEqual(ui.announcements, ['Disconnected.']);

  ui.advance(1000);
  const firstStale = ui.text('staleMsg');
  ui.advance(1000);
  assert.notEqual(ui.text('staleMsg'), firstStale, 'freshness timer must still update staleMsg');
  assert.deepEqual(ui.announcements, ['Disconnected.'], 'freshness ticks must not change the announcer');

  ui.advance(pollMs - 2000);
  ui.requests[2].fail();
  await flush();
  assert.deepEqual(ui.announcements, ['Disconnected.'], 'consecutive failures must announce disconnect only once');

  ui.advance(pollMs);
  await reply(ui.requests[3], 'recovered');
  assert.deepEqual(ui.announcements, ['Disconnected.', 'Reconnected.']);

  ui.advance(pollMs);
  await reply(ui.requests[4], 'steady');
  assert.deepEqual(ui.announcements, ['Disconnected.', 'Reconnected.'], 'steady polls must not re-announce reconnect');
});

test('health reasons announce only when joined text changes and respect SSR seed', async () => {
  const ui = openConsole();
  await reply(ui.requests[0], 't0', { health: 'healthy', health_reasons: [] });
  assert.deepEqual(ui.announcements, []);

  ui.advance(pollMs);
  await reply(ui.requests[1], 't1', { health: 'degraded', health_reasons: ['collector a failed'] });
  assert.deepEqual(ui.announcements, ['collector a failed']);

  ui.advance(pollMs);
  await reply(ui.requests[2], 't2', { health: 'degraded', health_reasons: ['collector a failed'] });
  assert.deepEqual(ui.announcements, ['collector a failed']);

  ui.advance(pollMs);
  await reply(ui.requests[3], 't3', { health: 'degraded', health_reasons: ['collector a failed', 'collector b failed'] });
  assert.deepEqual(ui.announcements, ['collector a failed', 'collector a failed · collector b failed']);

  ui.advance(pollMs);
  await reply(ui.requests[4], 't4', { health: 'healthy', health_reasons: [] });
  assert.deepEqual(ui.announcements, ['collector a failed', 'collector a failed · collector b failed', 'Healthy.']);

  const seededPage = page.replace('<span id="healthReasonsText"></span>', '<span id="healthReasonsText">collector a failed</span>');
  const seeded = openConsole({ pageHtml: seededPage });
  await reply(seeded.requests[0], 's0', { health: 'degraded', health_reasons: ['collector a failed'] });
  assert.deepEqual(seeded.announcements, [], 'first poll must not re-announce SSR-rendered health reasons');
});

test('reconnect and changed health reasons in one poll combine into one announcement', async () => {
  const ui = openConsole();
  await reply(ui.requests[0], 't0', { health: 'healthy', health_reasons: [] });
  assert.deepEqual(ui.announcements, []);

  ui.advance(pollMs);
  ui.requests[1].fail();
  await flush();
  assert.deepEqual(ui.announcements, ['Disconnected.']);

  ui.advance(pollMs);
  await reply(ui.requests[2], 't2', { health: 'degraded', health_reasons: ['collector a failed'] });
  assert.deepEqual(ui.announcements, ['Disconnected.', 'Reconnected. collector a failed']);
  assert.ok(ui.text('announcer').includes('Reconnected.'), 'announcer must retain reconnect message');
  assert.ok(ui.text('announcer').includes('collector a failed'), 'announcer must include updated health reason');
});

test('filter count announces on user input and stays silent on background applyFilter', () => {
  const rows = [
    { textContent: 'users', style: { display: '' } },
    { textContent: 'devices', style: { display: '' } },
  ];
  const ui = openConsole({ rows });
  ui.setFilter('user');
  ui.applyFilter();
  assert.equal(ui.text('filterCount'), '1 of 2');
  assert.deepEqual(ui.announcements, []);

  ui.filterAll();
  assert.deepEqual(ui.announcements, ['1 of 2 collectors shown']);
});

class FakeNode {
  constructor(nodeType, nodeName, valueOrAttrs = null, children = []) {
    this.nodeType = nodeType;
    this.nodeName = nodeName;
    this.namespaceURI = 'http://www.w3.org/1999/xhtml';
    this.parentNode = null;
    this.childNodes = [];
    if (nodeType === 3) {
      this.nodeValue = valueOrAttrs ?? '';
      this.attributes = [];
    } else {
      this.nodeValue = null;
      this.attributes = [];
      if (valueOrAttrs) {
        for (const [name, value] of Object.entries(valueOrAttrs)) this.setAttribute(name, value);
      }
      for (const ch of children) this.appendChild(ch);
    }
  }
  getAttribute(name) {
    const a = this.attributes.find(x => x.name === name);
    return a ? a.value : null;
  }
  hasAttribute(name) {
    return this.attributes.some(x => x.name === name);
  }
  setAttribute(name, value) {
    const v = String(value);
    const a = this.attributes.find(x => x.name === name);
    if (a) a.value = v;
    else this.attributes.push({ name, value: v });
  }
  removeAttribute(name) {
    const idx = this.attributes.findIndex(x => x.name === name);
    if (idx >= 0) this.attributes.splice(idx, 1);
  }
  appendChild(child) {
    if (child.parentNode) {
      const i = child.parentNode.childNodes.indexOf(child);
      if (i >= 0) child.parentNode.childNodes.splice(i, 1);
    }
    child.parentNode = this;
    this.childNodes.push(child);
    return child;
  }
  replaceChild(next, cur) {
    const idx = this.childNodes.indexOf(cur);
    assert.ok(idx >= 0, 'replaceChild target must be a child');
    if (next.parentNode) {
      const pi = next.parentNode.childNodes.indexOf(next);
      if (pi >= 0) next.parentNode.childNodes.splice(pi, 1);
    }
    cur.parentNode = null;
    next.parentNode = this;
    this.childNodes[idx] = next;
    return cur;
  }
  replaceChildren(...nodes) {
    for (const old of this.childNodes) old.parentNode = null;
    this.childNodes = [];
    for (const n of nodes) this.appendChild(n);
  }
  cloneNode(deep = false) {
    if (this.nodeType === 3) return new FakeNode(3, '#text', this.nodeValue);
    const attrs = {};
    for (const a of this.attributes) attrs[a.name] = a.value;
    const kids = deep ? this.childNodes.map(c => c.cloneNode(true)) : [];
    return new FakeNode(this.nodeType, this.nodeName, attrs, kids);
  }
  isEqualNode(other) {
    if (!other || this.nodeType !== other.nodeType || this.nodeName !== other.nodeName || this.namespaceURI !== other.namespaceURI) return false;
    if (this.nodeType === 3) return this.nodeValue === other.nodeValue;
    if (this.attributes.length !== other.attributes.length) return false;
    for (const a of this.attributes) {
      if (other.getAttribute(a.name) !== a.value) return false;
    }
    if (this.childNodes.length !== other.childNodes.length) return false;
    return this.childNodes.every((c, i) => c.isEqualNode(other.childNodes[i]));
  }
}

const fakeEl = (tag, attrs, ...children) => new FakeNode(1, tag.toUpperCase(), attrs, children);
const fakeText = text => new FakeNode(3, '#text', text);

test('morphChildren preserves unchanged nodes, updates text and attrs in place, and replaces mismatched children', () => {
  const ui = openConsole();

  const row1 = fakeEl('tr', null, fakeEl('td', null, fakeEl('code', null, fakeText('devices'))), fakeEl('td', null, fakeText('10')));
  const nameText = fakeText('signins');
  const nameCell = fakeEl('td', null, fakeEl('code', null, nameText));
  const metricText = fakeText('5');
  const metricCell = fakeEl('td', { class: 'num', style: 'display:none' }, metricText);
  const row2 = fakeEl('tr', null, nameCell, metricCell);
  const host = fakeEl('tbody', { id: 'capacityVolumeBody' }, row1, row2);

  const next = host.cloneNode(false);
  next.appendChild(fakeEl('tr', null, fakeEl('td', null, fakeEl('code', null, fakeText('devices'))), fakeEl('td', null, fakeText('10'))));
  next.appendChild(fakeEl('tr', null, fakeEl('td', null, fakeEl('code', null, fakeText('signins'))), fakeEl('td', { class: 'num ok' }, fakeText('6'))));

  ui.morphChildren(host, next);

  assert.equal(host.childNodes[0], row1, 'unchanged sibling row must keep identity');
  assert.equal(host.childNodes[1], row2, 'morphed row must keep identity');
  assert.equal(row2.childNodes[0], nameCell, 'unchanged cell must keep identity');
  assert.equal(nameCell.childNodes[0].childNodes[0], nameText, 'unchanged text node must keep identity');
  assert.equal(row2.childNodes[1], metricCell, 'changed cell must keep identity');
  assert.equal(metricCell.childNodes[0], metricText, 'changed text node must update in place');
  assert.equal(metricText.nodeValue, '6');
  assert.equal(metricCell.getAttribute('class'), 'num ok');
  assert.equal(metricCell.hasAttribute('style'), false);

  // Multiple mismatched children in one parent must all be replaced without live-list skipping.
  const keepSpan = fakeEl('span', null, fakeText('keep'));
  const parent = fakeEl('div', null, fakeText('a'), keepSpan, fakeEl('em', null, fakeText('b')));
  const nextParent = parent.cloneNode(false);
  const rep0 = fakeEl('strong', null, fakeText('A'));
  const rep2 = fakeEl('code', null, fakeText('B'));
  nextParent.appendChild(rep0);
  nextParent.appendChild(fakeEl('span', null, fakeText('keep')));
  nextParent.appendChild(rep2);
  ui.morphChildren(parent, nextParent);
  assert.equal(parent.childNodes[0], rep0);
  assert.equal(parent.childNodes[1], keepSpan);
  assert.equal(parent.childNodes[2], rep2);

  // Host child count mismatch falls back to replaceChildren without replacing host itself.
  const nextShorter = host.cloneNode(false);
  const onlyRow = fakeEl('tr', null, fakeEl('td', null, fakeText('empty')));
  nextShorter.appendChild(onlyRow);
  ui.morphChildren(host, nextShorter);
  assert.equal(host.childNodes.length, 1);
  assert.equal(host.childNodes[0], onlyRow);
  assert.equal(onlyRow.parentNode, host);
});
