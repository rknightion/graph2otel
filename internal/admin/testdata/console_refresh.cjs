const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const test = require('node:test');
const { runInNewContext } = require('node:vm');

const { page, status, cardinality, richPage, richStatus, richCardinality } = JSON.parse(readFileSync(0, 'utf8'));
const flush = () => new Promise(resolve => setImmediate(resolve));
const pollMs = 4000; // The test's AdminConfig.RefreshInterval.

function deferred() {
  let resolve, reject;
  const promise = new Promise((r, rej) => { resolve = r; reject = rej; });
  return { promise, resolve, reject };
}

class FakeNode extends EventTarget {
  constructor(nodeType, nodeName, valueOrAttrs = null, children = []) {
    super();
    this.nodeType = nodeType;
    this.nodeName = nodeName;
    this.namespaceURI = 'http://www.w3.org/1999/xhtml';
    this.parentNode = null;
    this.childNodes = [];
    this.style = { display: '' };
    this.value = '';
    this._innerHTML = '';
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
  get textContent() {
    if (this.nodeType === 3) return this.nodeValue;
    return this.childNodes.map(c => c.textContent).join('');
  }
  set textContent(v) {
    const s = v == null ? '' : String(v);
    if (this.nodeType === 3) { this.nodeValue = s; return; }
    for (const old of this.childNodes) old.parentNode = null;
    this.childNodes = [];
    if (s !== '') this.appendChild(new FakeNode(3, '#text', s));
  }
  get className() { return this.getAttribute('class') || ''; }
  set className(v) {
    const s = v == null ? '' : String(v);
    if (s === '') this.removeAttribute('class');
    else this.setAttribute('class', s);
  }
  get hidden() { return this.hasAttribute('hidden'); }
  set hidden(v) {
    if (v) this.setAttribute('hidden', '');
    else this.removeAttribute('hidden');
  }
  get disabled() { return this.hasAttribute('disabled'); }
  set disabled(v) {
    if (v) this.setAttribute('disabled', '');
    else this.removeAttribute('disabled');
  }
  get title() { return this.getAttribute('title') || ''; }
  set title(v) { this.setAttribute('title', v); }
  get innerHTML() { return this._innerHTML; }
  set innerHTML(v) { this._innerHTML = String(v ?? ''); }
  get lastChild() { return this.childNodes[this.childNodes.length - 1] || null; }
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
    if (child.nodeType === 11) {
      for (const sub of [...child.childNodes]) this.appendChild(sub);
      return child;
    }
    if (child.parentNode) {
      const i = child.parentNode.childNodes.indexOf(child);
      if (i >= 0) child.parentNode.childNodes.splice(i, 1);
    }
    child.parentNode = this;
    this.childNodes.push(child);
    return child;
  }
  removeChild(child) {
    const idx = this.childNodes.indexOf(child);
    if (idx >= 0) {
      this.childNodes.splice(idx, 1);
      child.parentNode = null;
    }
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
    const copy = new FakeNode(this.nodeType, this.nodeName, attrs, kids);
    copy._innerHTML = this._innerHTML;
    return copy;
  }
  isEqualNode(other) {
    if (!other || this.nodeType !== other.nodeType || this.nodeName !== other.nodeName || this.namespaceURI !== other.namespaceURI) return false;
    if (this.nodeType === 3) return this.nodeValue === other.nodeValue;
    if (this._innerHTML !== other._innerHTML) return false;
    if (this.attributes.length !== other.attributes.length) return false;
    for (const a of this.attributes) {
      if (other.getAttribute(a.name) !== a.value) return false;
    }
    if (this.childNodes.length !== other.childNodes.length) return false;
    return this.childNodes.every((c, i) => c.isEqualNode(other.childNodes[i]));
  }
  getBoundingClientRect() {
    return this._rect || { left: 0, top: 0, width: 300, height: 110 };
  }
  contains(other) {
    let cur = other;
    while (cur) {
      if (cur === this) return true;
      cur = cur.parentNode;
    }
    return false;
  }
  querySelector(sel) {
    const match = n => {
      if (n.nodeType !== 1) return false;
      if (sel.startsWith('.')) return n.className.split(/\s+/).includes(sel.slice(1));
      if (sel.startsWith('#')) return n.getAttribute('id') === sel.slice(1);
      return n.nodeName === sel.toUpperCase();
    };
    const walk = n => {
      for (const c of n.childNodes) {
        if (match(c)) return c;
        const found = walk(c);
        if (found) return found;
      }
      return null;
    };
    return walk(this);
  }
}

function findRows(root) {
  const out = [];
  const walk = (n, inTbody) => {
    const nextTbody = inTbody || n.nodeName === 'TBODY';
    if (nextTbody && n.nodeName === 'TR') out.push(n);
    for (const c of n.childNodes) walk(c, nextTbody);
  };
  walk(root, false);
  return out;
}

// Run the scripts served by GET / in page order. Stand in only for the browser
// edges needed by the controls: DOM nodes, status/cardinality fetches, and the clock.
function openConsole({ pageHtml = page, rows = null, storedTheme = null, osDark = false } = {}) {
  const requests = [], fetches = [], timers = new Map(), nodes = new Map();
  let now = 0, timerId = 0, activeElement = null;
  const decodeHtml = s => s
    .replace(/&middot;/g, '·')
    .replace(/&mdash;/g, '—')
    .replace(/&infin;/g, '∞')
    .replace(/&amp;/g, '&');
  const mountId = (id, required) => {
    const markup = pageHtml.match(new RegExp(`<([a-z0-9-]+)([^>]* id="${id}"[^>]*)>([^<]*)`, 'i'));
    if (!required && !markup) return;
    assert.ok(markup, `page is missing #${id}`);
    const node = new FakeNode(1, markup[1].toUpperCase());
    node.focus = () => { if (!node.disabled) activeElement = node; };
    if (/\bhidden\b/.test(markup[2])) node.hidden = true;
    const titleMatch = markup[2].match(/\btitle="([^"]*)"/i);
    if (titleMatch) node.setAttribute('title', titleMatch[1]);
    const ariaLabelMatch = markup[2].match(/\baria-label="([^"]*)"/i);
    if (ariaLabelMatch) node.setAttribute('aria-label', ariaLabelMatch[1]);
    const typeMatch = markup[2].match(/\btype="([^"]*)"/i);
    if (typeMatch) node.setAttribute('type', typeMatch[1]);
    if (markup[3]) node.textContent = decodeHtml(markup[3]);
    nodes.set(id, node);
  };
  for (const id of [
    'themeToggle', 'pauseBtn', 'refreshNow', 'retryNow', 'generatedAt', 'updatedAgo',
    'staleBanner', 'staleMsg', 'announcer', 'healthReasons', 'healthReasonsText',
    'readinessBadge', 'ruReadiness', 'ruReadinessReason',
    'collectorFilter', 'filterCount', 'uptime', 'headerUptime',
    'cardTotalSeries', 'cardMetricCount',
    'cardPerMetricLimit', 'cardOffenderCount', 'cardOffendersHeading',
    'cardOffendersWrap', 'cardOffendersBody', 'cardMetricsWrap',
    'cardMetricsEmpty', 'cardMetricsBody', 'tenants', 'throttle', 'skipLink', 'main',
  ]) mountId(id, true);
  nodes.get('staleBanner').appendChild(nodes.get('retryNow'));
  for (const id of [
    'deliveryStatus', 'metricDeliveryState', 'metricDeliveryAttempts', 'metricDeliverySuccesses',
    'metricDeliveryFailures', 'metricDeliveryFlushLine', 'metricDeliveryFlushFailures',
    'metricDeliveryShutdownFailures', 'metricDeliveryLastSuccess', 'metricDeliveryLastFailure',
    'logDeliveryState', 'logDeliveryAttempts', 'logDeliverySuccesses',
    'logDeliveryFailures', 'logDeliveryFlushLine', 'logDeliveryFlushFailures',
    'logDeliveryShutdownFailures', 'logDeliveryLastSuccess', 'logDeliveryLastFailure',
    'capacityStatus', 'capacityMetricBytes', 'capacityMetricRetries',
    'capacityLogBytes', 'capacityLogRetries', 'capacityVolumeBody',
    'costStatus', 'costProjected', 'costInterval', 'costBudget', 'costBudgetDetail', 'capacityCostBody',
  ]) mountId(id, false);
  for (const badge of [
    { id: 'tabFailing', countId: 'tabFailingN' },
    { id: 'tabOffenders', countId: 'tabOffendersN' },
  ]) {
    const outer = pageHtml.match(new RegExp(`<span([^>]* id="${badge.id}"[^>]*)>([\\s\\S]*?)<\\/span>\\s*<\\/button>`, 'i'));
    assert.ok(outer, `page is missing #${badge.id}`);
    const badgeNode = new FakeNode(1, 'SPAN');
    if (/\bhidden\b/.test(outer[1])) badgeNode.hidden = true;
    const titleMatch = outer[1].match(/\btitle="([^"]*)"/i);
    if (titleMatch) badgeNode.setAttribute('title', titleMatch[1]);
    const inner = outer[2];
    const countMatch = inner.match(new RegExp(`<span id="${badge.countId}">([^<]*)<\\/span>`, 'i'));
    assert.ok(countMatch, `page is missing #${badge.countId} inside #${badge.id}`);
    const countNode = new FakeNode(1, 'SPAN', { id: badge.countId });
    countNode.textContent = countMatch[1];
    badgeNode.appendChild(countNode);
    const srMatch = inner.match(/<span class="sr-only">([^<]*)<\/span>/i);
    if (srMatch) {
      const srNode = new FakeNode(1, 'SPAN', { class: 'sr-only' });
      srNode.textContent = srMatch[1];
      badgeNode.appendChild(srNode);
    }
    nodes.set(badge.id, badgeNode);
    nodes.set(badge.countId, countNode);
  }
  const charts = {};
  for (const name of ['Goroutines', 'Heap', 'GC', 'Emit', 'Card', 'Failing', 'Duration']) {
    const svgId = 'ch' + name;
    const lgId = 'lg' + name;
    assert.ok(pageHtml.includes(`id="${lgId}"`), `page is missing #${lgId}`);
    assert.ok(pageHtml.includes(`id="${svgId}"`), `page is missing #${svgId}`);
    const svgMatch = pageHtml.match(new RegExp(`<svg([^>]* id="${svgId}"[^>]*)>`, 'i'));
    assert.ok(svgMatch, `page is missing <svg id="${svgId}">`);
    const svgAttrs = { class: 'chart', id: svgId };
    const roleMatch = svgMatch[1].match(/\brole="([^"]*)"/i);
    if (roleMatch) svgAttrs.role = roleMatch[1];
    const ariaLabelMatch = svgMatch[1].match(/\baria-label="([^"]*)"/i);
    if (ariaLabelMatch) svgAttrs['aria-label'] = ariaLabelMatch[1];
    const card = new FakeNode(1, 'DIV', { class: 'card' });
    const lg = new FakeNode(1, 'DIV', { class: 'legend', id: lgId });
    const wrap = new FakeNode(1, 'DIV', { class: 'chart-wrap', tabindex: '0', role: 'group' });
    const svg = new FakeNode(1, 'SVG', svgAttrs);
    svg.namespaceURI = 'http://www.w3.org/2000/svg';
    const tip = new FakeNode(1, 'DIV', { class: 'chart-tip' });
    wrap.appendChild(svg);
    wrap.appendChild(tip);
    card.appendChild(lg);
    card.appendChild(wrap);
    nodes.set(lgId, lg);
    nodes.set(svgId, svg);
    charts[svgId] = { card, lg, wrap, svg, tip };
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
  const docTarget = new EventTarget();
  const docEl = new FakeNode(1, 'HTML');
  const storage = new Map();
  if (storedTheme != null) storage.set('graph2otel-theme', storedTheme);
  const mediaTarget = new EventTarget();
  let prefersDark = osDark;
  const mediaQuery = {
    get matches() { return prefersDark; },
    addEventListener: mediaTarget.addEventListener.bind(mediaTarget),
    removeEventListener: mediaTarget.removeEventListener.bind(mediaTarget),
    dispatchChange(nextDark) {
      prefersDark = nextDark;
      mediaTarget.dispatchEvent(new Event('change'));
    },
  };
  const win = new EventTarget();
  win.matchMedia = q => (q === '(prefers-color-scheme: dark)' ? mediaQuery : { matches: false });
  const browser = {
    window: win,
    document: {
      documentElement: docEl,
      get activeElement() { return activeElement; },
      addEventListener: docTarget.addEventListener.bind(docTarget),
      removeEventListener: docTarget.removeEventListener.bind(docTarget),
      dispatchEvent: docTarget.dispatchEvent.bind(docTarget),
      getElementById: id => nodes.get(id) ?? null,
      querySelector: () => null,
      querySelectorAll: sel => (sel === '#tenants table tbody tr' ? (rows ?? findRows(nodes.get('tenants'))) : []),
      createElement: tag => new FakeNode(1, tag.toUpperCase()),
      createElementNS: (ns, tag) => {
        const n = new FakeNode(1, tag.toUpperCase());
        n.namespaceURI = ns;
        return n;
      },
      createTextNode: text => new FakeNode(3, '#text', text),
      createDocumentFragment: () => new FakeNode(11, '#document-fragment'),
    },
    localStorage: {
      getItem: k => storage.get(k) ?? null,
      setItem: (k, v) => storage.set(k, String(v)),
    },
    location: { hash: '' },
    Date: class extends Date { static now() { return now; } },
    fetch(url, opts) {
      assert.equal(opts && opts.cache, 'no-store', `fetch(${url}) must disable cache`);
      assert.ok(url === '/api/status.json' || url === '/api/cardinality.json', `unexpected fetch url: ${url}`);
      const headers = deferred(), body = deferred();
      const entry = {
        url,
        sendHeaders: () => headers.resolve({ ok: true, json: () => body.promise }),
        sendBody: data => body.resolve(data),
        fail: (code = 503) => headers.resolve({ ok: false, status: code }),
        reject: (err = new TypeError('Failed to fetch')) => headers.reject(err),
        rejectBody: (err = new SyntaxError('Unexpected token <')) => body.reject(err),
      };
      fetches.push(entry);
      if (url === '/api/status.json') {
        const poll = {
          status: entry,
          cardinality: null,
          sendHeaders() {
            poll.status.sendHeaders();
            poll.cardinality.sendHeaders();
          },
          sendBody(generated_at, extraStatus = {}, extraCard = {}) {
            poll.status.sendBody({ ...status, generated_at, ...extraStatus });
            poll.cardinality.sendBody({ ...cardinality, ...extraCard });
          },
          fail(code = 503) {
            poll.status.fail(code);
            poll.cardinality.fail(code);
          },
          reject(err) {
            poll.status.reject(err);
            poll.cardinality.reject(err);
          },
        };
        requests.push(poll);
      } else {
        const poll = requests[requests.length - 1];
        assert.ok(poll && !poll.cardinality, 'cardinality fetch without matching status fetch');
        poll.cardinality = entry;
      }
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
    fetches,
    announcements,
    location: browser.location,
    docEl,
    storage,
    mediaQuery,
    get activeElement() { return browser.document.activeElement; },
    node: id => nodes.get(id),
    chart: id => charts[id],
    doc: docTarget,
    morphChildren: browser.morphChildren,
    applyFilter: browser.applyFilter,
    filterAll: browser.filterAll,
    formatCost: browser.formatCost,
    formatBytes: browser.formatBytes,
    humanBytes: browser.humanBytes,
    formatCount: browser.formatCount,
    formatToken: browser.formatToken,
    formatInterval: browser.formatInterval,
    formatDurationMs: browser.formatDurationMs,
    setFilter: v => { nodes.get('collectorFilter').value = v; },
    click: id => {
      const ev = new Event('click', { cancelable: true });
      nodes.get(id).dispatchEvent(ev);
      return ev;
    },
    keydown: (target, key) => {
      const ev = new Event('keydown', { cancelable: true });
      ev.key = key;
      target.dispatchEvent(ev);
      return ev;
    },
    blur: target => {
      const ev = new Event('blur');
      target.dispatchEvent(ev);
      return ev;
    },
    pointer: (target, type, init = {}) => {
      const { target: customTarget, ...rest } = init;
      const ev = new Event(type, { cancelable: true });
      Object.assign(ev, rest);
      if (customTarget !== undefined) {
        Object.defineProperty(ev, 'target', { value: customTarget, configurable: true });
      }
      target.dispatchEvent(ev);
      return ev;
    },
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

async function reply(request, stamp, extraStatus, extraCard) {
  request.sendHeaders();
  request.sendBody(stamp, extraStatus, extraCard);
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
  ui.advance(pollMs);
  ui.click('refreshNow');
  assert.equal(ui.requests.length, 3);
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

test('refresh polls status and cardinality together and updates cardinality, header uptime, and collector cursors', async () => {
  const ui = openConsole();
  assert.deepEqual(
    ui.fetches.map(f => f.url),
    ['/api/status.json', '/api/cardinality.json'],
    'each poll must request both status and cardinality endpoints'
  );
  assert.equal(ui.node('tabOffenders').hidden, true, '#tabOffenders starts hidden when there are no offenders');

  const firstCard = {
    total_active_series: 195,
    metric_count: 2,
    per_metric_limit: 100,
    metrics: [
      { metric: 'graph2otel.signins.total', count: 105, capped: true, headroom_pct: 0 },
      { metric: 'graph2otel.users.total', count: 90, capped: false, headroom_pct: 10 },
    ],
    offenders: [
      { metric: 'graph2otel.signins.total', count: 105, capped: true, headroom_pct: 0 },
      { metric: 'graph2otel.users.total', count: 90, capped: false, headroom_pct: 10 },
    ],
  };
  const firstTenants = [{
    tenant_id: 'tenant-a',
    enabled_count: 3,
    collectors: [
      {
        name: 'entra.signins',
        enabled: true,
        has_run: true,
        last_success: true,
        interval_seconds: 300,
        runs: 2,
        success_rate_pct: 100,
        state: {
          kind: 'window',
          watermark: '2026-07-19T12:00:00Z',
          staleness: '5m0s',
          seen_ids: 7,
          in_flight_job: 'job-42',
        },
      },
      {
        name: 'entra.audit.cold',
        enabled: true,
        has_run: true,
        last_success: true,
        interval_seconds: 300,
        runs: 1,
        success_rate_pct: 100,
        state: {
          kind: 'window',
          seen_ids: 3,
          in_flight_job: 'job-cold',
        },
      },
      {
        name: 'entra.signins.blob',
        enabled: true,
        has_run: true,
        last_success: true,
        interval_seconds: 300,
        runs: 1,
        success_rate_pct: 100,
        state: {
          kind: 'blob',
          byte_offset: 2048,
          blobs_tracked: 4,
          newest_blob: 'h=05/x.json',
        },
      },
    ],
  }];

  await reply(
    ui.requests[0],
    't1',
    { service: { ...status.service, uptime: '12m34s' }, tenants: firstTenants },
    firstCard
  );

  assert.equal(ui.text('uptime'), '12m34s');
  assert.equal(ui.text('headerUptime'), '12m34s');
  assert.equal(ui.node('tabOffenders').hidden, false);
  assert.equal(ui.text('tabOffendersN'), '2');
  assert.equal(ui.text('cardTotalSeries'), '195');
  assert.equal(ui.text('cardMetricCount'), '2');
  assert.equal(ui.text('cardPerMetricLimit'), '100');
  assert.equal(ui.text('cardOffenderCount'), '2');
  assert.equal(ui.node('cardOffenderCount').className, 'rv err');
  assert.equal(ui.node('cardOffendersHeading').hidden, false);
  assert.equal(ui.node('cardOffendersWrap').hidden, false);
  assert.equal(ui.node('cardMetricsWrap').hidden, false);
  assert.equal(ui.node('cardMetricsEmpty').hidden, true);

  const offenderRows = ui.node('cardOffendersBody').childNodes;
  assert.equal(offenderRows.length, 2);
  assert.equal(offenderRows[0].className, 't2o-row--alert');
  assert.equal(offenderRows[0].childNodes[1].textContent, 'uncounted');
  assert.equal(offenderRows[0].childNodes[1].childNodes[0].childNodes[0].childNodes[0].getAttribute('href'), '#i-warning-circle');
  assert.equal(offenderRows[0].childNodes[3].textContent, '0%');
  assert.equal(offenderRows[1].childNodes[1].textContent, 'near limit');
  assert.equal(offenderRows[1].childNodes[1].childNodes[0].childNodes[0].childNodes[0].getAttribute('href'), '#i-warning');
  assert.equal(offenderRows[1].childNodes[3].textContent, '10%');

  const metricRows = ui.node('cardMetricsBody').childNodes;
  assert.equal(metricRows.length, 2);
  assert.equal(metricRows[0].childNodes[1].textContent, 'uncounted');
  assert.equal(metricRows[1].childNodes[1].textContent, 'ok');
  assert.equal(metricRows[1].childNodes[1].childNodes[0].childNodes[0].childNodes[0].getAttribute('href'), '#s-circle');

  const firstOffenderRow = offenderRows[0];
  const collectorRows = findRows(ui.node('tenants'));
  assert.equal(collectorRows.length, 3);
  const windowCursor = collectorRows[0].childNodes[0].childNodes[1];
  assert.equal(windowCursor.textContent, 'watermark 2026-07-19T12:00:00Z · 5m0s behind · 7 seen · job job-42');
  assert.equal(windowCursor.lastChild.nodeName, 'CODE');
  assert.equal(windowCursor.lastChild.textContent, 'job-42');
  const coldCursor = collectorRows[1].childNodes[0].childNodes[1];
  assert.equal(coldCursor.textContent, 'cold start · 3 seen · job job-cold');
  assert.equal(coldCursor.lastChild.nodeName, 'CODE');
  assert.equal(coldCursor.lastChild.textContent, 'job-cold');
  const blobCursor = collectorRows[2].childNodes[0].childNodes[1];
  assert.equal(blobCursor.textContent, 'cursor 2048B · 4 blobs · newest h=05/x.json');
  assert.equal(blobCursor.childNodes.every(n => n.nodeName !== 'CODE'), true, 'newest_blob must remain plain text');

  // Second poll updates the first offender and keeps its DOM row identity via morphChildren.
  ui.advance(pollMs);
  assert.equal(ui.fetches.length, 4);
  await reply(
    ui.requests[1],
    't2',
    { service: { ...status.service, uptime: '12m38s' }, tenants: firstTenants },
    {
      total_active_series: 196,
      metric_count: 2,
      per_metric_limit: 100,
      metrics: [
        { metric: 'graph2otel.signins.total', count: 105, capped: true, headroom_pct: 0 },
        { metric: 'graph2otel.users.total', count: 91, capped: false, headroom_pct: 9 },
      ],
      offenders: [
        { metric: 'graph2otel.signins.total', count: 105, capped: true, headroom_pct: 0 },
        { metric: 'graph2otel.users.total', count: 91, capped: false, headroom_pct: 9 },
      ],
    }
  );
  assert.equal(ui.node('cardOffendersBody').childNodes[0], firstOffenderRow, 'morphChildren must preserve unchanged offender rows');
  assert.equal(ui.text('headerUptime'), '12m38s');

  // Third poll clears offenders and metrics with unlimited per_metric_limit.
  ui.advance(pollMs);
  await reply(
    ui.requests[2],
    't3',
    { service: { ...status.service, uptime: '12m42s' }, tenants: firstTenants },
    { total_active_series: 0, metric_count: 0, per_metric_limit: 0, metrics: [] }
  );
  assert.equal(ui.node('tabOffenders').hidden, true);
  assert.equal(ui.text('tabOffendersN'), '0');
  assert.equal(ui.text('cardPerMetricLimit'), '∞');
  assert.equal(ui.text('cardOffenderCount'), '0');
  assert.equal(ui.node('cardOffenderCount').className, 'rv');
  assert.equal(ui.node('cardOffendersHeading').hidden, true);
  assert.equal(ui.node('cardOffendersWrap').hidden, true);
  assert.equal(ui.node('cardMetricsWrap').hidden, true);
  assert.equal(ui.node('cardMetricsEmpty').hidden, false);
});

test('failed cardinality request shows stale banner even when status succeeds', async () => {
  const ui = openConsole();
  await reply(ui.requests[0], 't0');
  assert.ok(!ui.disconnected());

  ui.advance(pollMs);
  ui.requests[1].status.sendHeaders();
  ui.requests[1].status.sendBody({ ...status, generated_at: 't1' });
  ui.requests[1].cardinality.fail(503);
  await flush();

  assert.ok(ui.disconnected(), 'a failed cardinality fetch must show the disconnect banner');
  assert.deepEqual(ui.announcements, ['Disconnected.']);
  assert.equal(ui.text('generatedAt'), 't0', 'partial failure must not advance displayed snapshot');

  ui.advance(pollMs);
  await reply(ui.requests[2], 't2');
  assert.ok(!ui.disconnected());
  assert.deepEqual(ui.announcements, ['Disconnected.', 'Reconnected.']);
});

test('skip link focuses main without changing the active tab hash', () => {
  const ui = openConsole();
  ui.location.hash = '#collectors';
  const ev = ui.click('skipLink');
  assert.equal(ev.defaultPrevented, true, 'skip link click must prevent hash navigation');
  assert.ok(ui.activeElement === ui.node('main'), 'skip link click must focus #main');
  assert.equal(ui.location.hash, '#collectors', 'skip link click must keep the active tab hash');
});

test('rebuildTenants and rebuildThrottle emit h2 and h3 headings instead of div.sub-h', async () => {
  const ui = openConsole();
  await reply(ui.requests[0], 't0', {
    tenants: [{
      tenant_id: 'tenant-a',
      enabled_count: 1,
      collectors: [{
        name: 'devices',
        enabled: true,
        has_run: true,
        last_success: true,
        interval_seconds: 300,
        runs: 1,
        success_rate_pct: 100,
      }],
      rate_limits: [{
        workload: 'reporting',
        limit_per_sec: 0.5,
        burst: 5,
        tokens_available: 4,
        headroom_pct: 80,
        headroom_series: [100, 80],
      }],
    }],
  });
  const tenantHeadings = ui.node('tenants').childNodes.filter(n => n.className === 'sub-h');
  assert.equal(tenantHeadings.length, 1);
  assert.equal(tenantHeadings[0].nodeName, 'H2');
  const throttleHeadings = ui.node('throttle').childNodes.filter(n => n.className === 'sub-h');
  assert.equal(throttleHeadings.length, 1);
  assert.equal(throttleHeadings[0].nodeName, 'H3');
});

test('chart keyboard navigation steps samples, announces on keys only, hides on Escape/blur, and survives redraws', async () => {
  const ui = openConsole();
  await reply(ui.requests[0], 't0', {
    runtime: { ...status.runtime, goroutines_series: [10, 20, 30, 40] },
    throughput: { ...status.throughput, metric_points_series: [1.0, 2.0, 3.0], log_records_series: [0.5, 1.5, 2.5] },
    cardinality: { series: [42] },
  });

  const gor = ui.chart('chGoroutines');
  const emit = ui.chart('chEmit');
  const card = ui.chart('chCard');
  assert.equal(gor.tip.style.display, '');

  // Chart with < 2 samples (chCard) guards cleanly and makes no announcements.
  ui.keydown(card.wrap, 'ArrowRight');
  ui.keydown(card.wrap, 'End');
  assert.notEqual(card.tip.style.display, 'block');
  assert.deepEqual(ui.announcements, []);

  // ArrowRight from unselected starts at index 0; ArrowRight/End/ArrowLeft/Home step and announce.
  const evRight = ui.keydown(gor.wrap, 'ArrowRight');
  assert.equal(evRight.defaultPrevented, true);
  assert.equal(gor.tip.style.display, 'block');
  assert.equal(gor.tip.textContent, 'goroutines 10');
  const cross = () => gor.svg.querySelector('.cross');
  const dot = () => gor.svg.querySelector('.dot');
  assert.equal(cross().style.display, '');
  assert.equal(dot().style.display, '');
  assert.equal(cross().getAttribute('x1'), '44');

  ui.keydown(gor.wrap, 'ArrowRight');
  assert.equal(gor.tip.textContent, 'goroutines 20');

  ui.keydown(gor.wrap, 'End');
  assert.equal(gor.tip.textContent, 'goroutines 40');

  ui.keydown(gor.wrap, 'ArrowLeft');
  assert.equal(gor.tip.textContent, 'goroutines 30');

  ui.keydown(gor.wrap, 'Home');
  assert.equal(gor.tip.textContent, 'goroutines 10');
  assert.deepEqual(ui.announcements, [
    'goroutines 10',
    'goroutines 20',
    'goroutines 40',
    'goroutines 30',
    'goroutines 10',
  ]);

  // Multi-series chart formats both series; Escape hides without moving focus; blur hides.
  ui.keydown(emit.wrap, 'ArrowLeft');
  assert.equal(emit.tip.textContent, 'metrics/s 3.0 · logs/s 2.5');
  assert.equal(ui.announcements[ui.announcements.length - 1], 'metrics/s 3.0 · logs/s 2.5');
  ui.keydown(emit.wrap, 'Escape');
  assert.equal(emit.tip.style.display, 'none');
  assert.equal(emit.svg.querySelector('.cross').style.display, 'none');
  assert.equal(emit.svg.querySelector('.dot').style.display, 'none');

  ui.keydown(emit.wrap, 'Home');
  assert.equal(emit.tip.style.display, 'block');
  ui.blur(emit.wrap);
  assert.equal(emit.tip.style.display, 'none');

  // Redraw keeps selected sample index (clamped to available samples) without re-announcing.
  ui.keydown(gor.wrap, 'End'); // index 3
  const countBeforeRedraw = ui.announcements.length;
  ui.advance(pollMs);
  await reply(ui.requests[1], 't1', {
    runtime: { ...status.runtime, goroutines_series: [15, 25, 35, 45] },
    cardinality: null,
  });
  assert.equal(gor.tip.style.display, 'block');
  assert.equal(gor.tip.textContent, 'goroutines 45');
  assert.equal(ui.announcements.length, countBeforeRedraw, 'redraw must not call announce()');

  // Clamping when series shrinks from 4 samples to 2 samples.
  ui.advance(pollMs);
  await reply(ui.requests[2], 't2', {
    runtime: { ...status.runtime, goroutines_series: [50, 60] },
    cardinality: null,
  });
  assert.equal(gor.tip.style.display, 'block');
  assert.equal(gor.tip.textContent, 'goroutines 60');

  // Chart switched off (series === null) guards cleanly on keys.
  ui.keydown(card.wrap, 'ArrowLeft');
  assert.notEqual(card.tip.style.display, 'block');
  assert.equal(ui.announcements.length, countBeforeRedraw);
});

test('the chart readout fits between both chart edges at the first and last samples', async () => {
  const ui = openConsole();
  const { svg, tip, wrap } = ui.chart('chEmit');
  const chartWidth = 254, tipWidth = 181.5;
  svg._rect = { width: chartWidth, height: 110, left: 0 };
  tip._rect = { width: tipWidth, height: 20 };
  await reply(ui.requests[0], 't0', {
    throughput: { metric_points_series: [18, 25], log_records_series: [4, 8] },
  });

  for (const [key, readout] of [['Home', 'metrics/s 18.0 · logs/s 4.0'], ['End', 'metrics/s 25.0 · logs/s 8.0']]) {
    ui.keydown(wrap, key);
    assert.equal(tip.style.display, 'block');
    assert.equal(tip.textContent, readout);
    const left = Number.parseFloat(tip.style.left);
    assert.ok(left >= 0 && left + tipWidth <= chartWidth, `${key} tooltip must fit inside the chart`);
  }
});

test('chart pointer events support mouse hover and touch tap without calling announce()', async () => {
  const ui = openConsole();
  await reply(ui.requests[0], 't0', {
    runtime: { ...status.runtime, goroutines_series: [10, 20, 30] },
  });
  const gor = ui.chart('chGoroutines');
  const overlay = () => gor.svg.querySelector('rect');

  // Mouse pointermove shows tooltip without announcing; pointerleave hides it.
  ui.pointer(overlay(), 'pointermove', { pointerType: 'mouse', clientX: 170 });
  assert.equal(gor.tip.style.display, 'block');
  assert.equal(gor.tip.textContent, 'goroutines 20');
  assert.deepEqual(ui.announcements, [], 'pointermove must not call announce()');

  ui.pointer(overlay(), 'pointerleave', { pointerType: 'mouse' });
  assert.equal(gor.tip.style.display, 'none');

  // Touch tap (pointerdown) shows tooltip and survives the synthetic pointerleave after pointerup.
  ui.pointer(overlay(), 'pointerdown', { pointerType: 'touch', clientX: 292 });
  assert.equal(gor.tip.style.display, 'block');
  assert.equal(gor.tip.textContent, 'goroutines 30');
  assert.deepEqual(ui.announcements, [], 'touch tap must not call announce()');

  ui.pointer(overlay(), 'pointerleave', { pointerType: 'touch' });
  assert.equal(gor.tip.style.display, 'block', 'touch pointerleave after tap must keep tooltip visible');

  // Tapping outside dismisses the tooltip.
  ui.pointer(ui.doc, 'pointerdown', { pointerType: 'touch', target: ui.node('main') });
  assert.equal(gor.tip.style.display, 'none');

  // pointercancel also dismisses cleanly.
  ui.pointer(overlay(), 'pointerdown', { pointerType: 'touch', clientX: 44 });
  assert.equal(gor.tip.style.display, 'block');
  ui.pointer(overlay(), 'pointercancel', { pointerType: 'touch' });
  assert.equal(gor.tip.style.display, 'none');
});

test('setReadiness shows reason below #ruReadiness when not ready and hides it when ready', async () => {
  const ui = openConsole();
  await reply(ui.requests[0], 't0', {
    readiness: {
      ready: false,
      state: 'waiting_for_first_success',
      reason: 'waiting for the first successful collector run',
    },
  });
  assert.equal(ui.node('ruReadiness').textContent, 'waiting for first success');
  assert.equal(ui.node('ruReadinessReason').hidden, false);
  assert.equal(ui.node('ruReadinessReason').textContent, 'waiting for the first successful collector run');
  assert.equal(ui.node('readinessBadge').title, 'waiting for the first successful collector run');

  ui.advance(pollMs);
  await reply(ui.requests[1], 't1', {
    readiness: {
      ready: true,
      state: 'ready',
      reason: 'ready: at least one tenant has completed a successful collector run',
    },
  });
  assert.equal(ui.node('ruReadiness').textContent, 'ready');
  assert.equal(ui.node('ruReadinessReason').hidden, true);
  assert.equal(ui.node('ruReadinessReason').textContent, '');
  assert.equal(ui.node('readinessBadge').title, 'ready: at least one tenant has completed a successful collector run');
});

test('themeToggle sets Switch to dark/light theme labels on load and toggle without aria-pressed', () => {
  const lightUI = openConsole();
  const ttLight = lightUI.node('themeToggle');
  assert.equal(ttLight.getAttribute('aria-label'), 'Switch to dark theme');
  assert.equal(ttLight.getAttribute('title'), 'Switch to dark theme');
  assert.equal(ttLight.title, 'Switch to dark theme');
  assert.equal(ttLight.hasAttribute('aria-pressed'), false);

  lightUI.click('themeToggle');
  assert.equal(lightUI.docEl.getAttribute('data-theme'), 'dark');
  assert.equal(ttLight.getAttribute('aria-label'), 'Switch to light theme');
  assert.equal(ttLight.getAttribute('title'), 'Switch to light theme');
  assert.equal(ttLight.title, 'Switch to light theme');
  assert.equal(ttLight.hasAttribute('aria-pressed'), false);

  lightUI.click('themeToggle');
  assert.equal(lightUI.docEl.getAttribute('data-theme'), 'light');
  assert.equal(ttLight.getAttribute('aria-label'), 'Switch to dark theme');
  assert.equal(ttLight.getAttribute('title'), 'Switch to dark theme');
  assert.equal(ttLight.hasAttribute('aria-pressed'), false);

  const storedDarkUI = openConsole({ storedTheme: 'dark' });
  assert.equal(storedDarkUI.node('themeToggle').getAttribute('aria-label'), 'Switch to light theme');
  assert.equal(storedDarkUI.node('themeToggle').getAttribute('title'), 'Switch to light theme');

  const osDarkUI = openConsole({ osDark: true });
  assert.equal(osDarkUI.node('themeToggle').getAttribute('aria-label'), 'Switch to light theme');
  assert.equal(osDarkUI.node('themeToggle').getAttribute('title'), 'Switch to light theme');
  osDarkUI.click('themeToggle');
  assert.equal(osDarkUI.docEl.getAttribute('data-theme'), 'light');
  assert.equal(osDarkUI.node('themeToggle').getAttribute('aria-label'), 'Switch to dark theme');
  assert.equal(osDarkUI.node('themeToggle').getAttribute('title'), 'Switch to dark theme');
});

test('setTabCount preserves .sr-only label spans inside #tabFailing and #tabOffenders', async () => {
  const ui = openConsole();
  assert.equal(ui.node('tabFailing').hidden, true);
  assert.equal(ui.node('tabOffenders').hidden, true);

  await reply(
    ui.requests[0],
    't1',
    { tenants: [{ tenant_id: 'tenant-a', enabled_count: 3, failing_count: 2, pending_count: 0, collectors: [] }] },
    {
      total_active_series: 195,
      metric_count: 2,
      per_metric_limit: 100,
      metrics: [{ metric: 'graph2otel.signins.total', count: 105, capped: true, headroom_pct: 0 }],
      offenders: [
        { metric: 'graph2otel.signins.total', count: 105, capped: true, headroom_pct: 0 },
        { metric: 'graph2otel.users.total', count: 90, capped: false, headroom_pct: 10 },
      ],
    }
  );

  assert.equal(ui.node('tabFailing').hidden, false);
  assert.equal(ui.text('tabFailingN'), '2');
  assert.equal(ui.node('tabFailing').querySelector('.sr-only')?.textContent, ' failing collectors');
  assert.equal(ui.text('tabFailing'), '2 failing collectors');

  assert.equal(ui.node('tabOffenders').hidden, false);
  assert.equal(ui.text('tabOffendersN'), '2');
  assert.equal(ui.node('tabOffenders').querySelector('.sr-only')?.textContent, ' high-cardinality offenders');
  assert.equal(ui.text('tabOffenders'), '2 high-cardinality offenders');

  ui.advance(pollMs);
  await reply(
    ui.requests[1],
    't2',
    { tenants: [{ tenant_id: 'tenant-a', enabled_count: 3, failing_count: 0, pending_count: 0, collectors: [] }] },
    { total_active_series: 0, metric_count: 0, per_metric_limit: 0, metrics: [] }
  );

  assert.equal(ui.node('tabFailing').hidden, true);
  assert.equal(ui.text('tabFailing'), '0 failing collectors');
  assert.equal(ui.node('tabOffenders').hidden, true);
  assert.equal(ui.text('tabOffenders'), '0 high-cardinality offenders');
});

test('refreshNow click does not require preventDefault on native button', () => {
  const ui = openConsole();
  const rn = ui.node('refreshNow');
  assert.equal(rn.nodeName, 'BUTTON');
  assert.equal(rn.getAttribute('type'), 'button');
  const before = ui.requests.length;
  const ev = ui.click('refreshNow');
  assert.equal(ev.defaultPrevented, false);
  assert.equal(ui.requests.length, before + 1);
});

test('manual Refresh and Retry mark only the clicked control busy and ignore repeat clicks while in flight', async () => {
  const ui = openConsole();
  const rn = ui.node('refreshNow');
  const rt = ui.node('retryNow');

  // Scheduled poll on load leaves both controls untouched.
  assert.equal(rn.getAttribute('aria-busy'), null);
  assert.equal(rn.disabled, false);
  assert.equal(rt.getAttribute('aria-busy'), null);
  assert.equal(rt.disabled, false);
  await reply(ui.requests[0], 't0');

  // Scheduled timer poll also leaves both controls untouched.
  ui.advance(pollMs);
  assert.equal(ui.requests.length, 2);
  assert.equal(rn.getAttribute('aria-busy'), null);
  assert.equal(rn.disabled, false);
  assert.equal(rt.getAttribute('aria-busy'), null);
  assert.equal(rt.disabled, false);
  await reply(ui.requests[1], 't1');

  // Refresh is unavailable while busy, but stays focusable and does not block scheduled polls.
  rn.focus();
  ui.click('refreshNow');
  assert.equal(ui.requests.length, 3);
  assert.equal(rn.getAttribute('aria-busy'), 'true');
  assert.equal(rn.disabled, false, 'busy Refresh must remain natively focusable');
  assert.equal(rn.getAttribute('aria-disabled'), 'true');
  assert.ok(ui.activeElement === rn, 'busy Refresh must retain focus');
  assert.equal(rt.getAttribute('aria-busy'), null);
  assert.equal(rt.getAttribute('aria-disabled'), null);

  ui.click('refreshNow');
  assert.equal(ui.requests.length, 3, 'repeat click on busy #refreshNow must be ignored');

  ui.advance(pollMs);
  assert.equal(ui.requests.length, 4, 'scheduled poll must not be blocked by in-flight manual refresh');
  assert.equal(rn.getAttribute('aria-busy'), 'true', 'in-flight manual refresh stays busy until its own request settles');

  await reply(ui.requests[2], 't2-manual');
  assert.equal(rn.getAttribute('aria-busy'), null, 'aria-busy must clear after manual refresh succeeds');
  assert.equal(rn.getAttribute('aria-disabled'), null, 'aria-disabled must clear after manual refresh succeeds');
  assert.ok(ui.activeElement === rn, 'Refresh must retain focus after success');
  await reply(ui.requests[3], 't3-poll');

  // Failing Retry leaves the banner open and focus on Retry.
  ui.advance(pollMs);
  ui.requests[4].fail(503);
  await flush();
  assert.ok(ui.disconnected());

  rt.focus();
  ui.click('retryNow');
  assert.equal(ui.requests.length, 6);
  assert.equal(rt.getAttribute('aria-busy'), 'true');
  assert.equal(rt.disabled, false, 'busy Retry must remain natively focusable');
  assert.equal(rt.getAttribute('aria-disabled'), 'true');
  assert.equal(rn.getAttribute('aria-busy'), null);
  assert.equal(rn.getAttribute('aria-disabled'), null);

  ui.click('retryNow');
  assert.equal(ui.requests.length, 6, 'repeat click on busy #retryNow must be ignored');

  ui.requests[5].fail(503);
  await flush();
  assert.equal(rt.getAttribute('aria-busy'), null, 'aria-busy must clear after failed retry');
  assert.equal(rt.getAttribute('aria-disabled'), null, 'aria-disabled must clear after failed retry');
  assert.ok(ui.disconnected() && ui.activeElement === rt, 'failed Retry must leave focus in the open banner');

  // Pausing while a manual refresh is in flight still clears busy state when the request settles.
  ui.click('refreshNow');
  assert.equal(rn.getAttribute('aria-busy'), 'true');
  assert.equal(rn.getAttribute('aria-disabled'), 'true');
  ui.click('pauseBtn');
  await reply(ui.requests[6], 'discarded-after-pause');
  assert.equal(rn.getAttribute('aria-busy'), null);
  assert.equal(rn.getAttribute('aria-disabled'), null);
});

test('reconnect transfers focus only if Retry still holds it when the banner closes', async () => {
  for (const moveFocus of [false, true]) {
    const ui = openConsole();
    ui.requests[0].fail(503);
    await flush();
    assert.ok(ui.disconnected());
    ui.node('retryNow').focus();
    ui.click('retryNow');
    if (moveFocus) ui.node('pauseBtn').focus();
    await reply(ui.requests[1], 'reconnected');
    assert.ok(!ui.disconnected());
    assert.ok(
      ui.activeElement === ui.node(moveFocus ? 'pauseBtn' : 'refreshNow'),
      moveFocus ? 'reconnect must not steal focus' : 'closing a focused Retry banner must move focus to Refresh'
    );
  }
});

test('stale banner shows sanitized HTTP status or network error and preserves it across 1s ticks', async () => {
  const ui = openConsole();
  await reply(ui.requests[0], 't0');

  // Non-OK status on /api/status.json shows HTTP 503 and survives 1s freshness ticks.
  ui.advance(pollMs);
  ui.requests[1].fail(503);
  await flush();
  assert.ok(ui.disconnected());
  assert.ok(ui.text('staleMsg').includes('HTTP 503'), `expected HTTP 503 in ${ui.text('staleMsg')}`);
  assert.deepEqual(ui.announcements, ['Disconnected.']);
  const at0 = ui.text('staleMsg');
  ui.advance(1000);
  const at1 = ui.text('staleMsg');
  assert.notEqual(at1, at0, 'tickFreshness must update relative age');
  assert.ok(at1.includes('HTTP 503'), `tickFreshness must preserve HTTP 503: ${at1}`);

  // Non-OK status on /api/cardinality.json alone shows HTTP 502 and survives ticks.
  ui.advance(pollMs - 1000);
  ui.requests[2].status.sendHeaders();
  ui.requests[2].status.sendBody({ ...status, generated_at: 't2' });
  ui.requests[2].cardinality.fail(502);
  await flush();
  assert.ok(ui.text('staleMsg').includes('HTTP 502'), `expected HTTP 502 in ${ui.text('staleMsg')}`);
  ui.advance(1000);
  assert.ok(ui.text('staleMsg').includes('HTTP 502'), `tickFreshness must preserve HTTP 502: ${ui.text('staleMsg')}`);

  // Fetch rejection shows sanitized "network error" without leaking raw exception text.
  ui.advance(pollMs - 1000);
  ui.requests[3].reject(new TypeError('ECONNREFUSED secret-internal-host:9999'));
  await flush();
  const netMsg = ui.text('staleMsg');
  assert.ok(netMsg.includes('network error'), `expected network error in ${netMsg}`);
  assert.equal(netMsg.includes('secret-internal-host'), false, 'raw exception text must never appear in stale banner');
  assert.equal(netMsg.includes('TypeError'), false, 'raw exception type must never appear in stale banner');
  ui.advance(1000);
  assert.ok(ui.text('staleMsg').includes('network error'), 'tickFreshness must preserve network error');

  // JSON parse rejection shows sanitized "network error" without leaking raw SyntaxError text.
  ui.advance(pollMs - 1000);
  ui.requests[4].status.sendHeaders();
  ui.requests[4].status.rejectBody(new SyntaxError('Unexpected token < at secret-payload'));
  ui.requests[4].cardinality.sendHeaders();
  ui.requests[4].cardinality.sendBody(cardinality);
  await flush();
  const parseMsg = ui.text('staleMsg');
  assert.ok(parseMsg.includes('network error'), `expected network error on parse rejection in ${parseMsg}`);
  assert.equal(parseMsg.includes('secret-payload'), false, 'raw parse error text must never appear in stale banner');
  ui.advance(1000);
  assert.ok(ui.text('staleMsg').includes('network error'), 'tickFreshness must preserve network error after parse failure');

  // Recovery clears the banner and its previous reason.
  ui.advance(pollMs - 1000);
  await reply(ui.requests[5], 'recovered');
  assert.ok(!ui.disconnected());
});

test('manual refresh while paused updates footer age once without restarting timers', async () => {
  const ui = openConsole();
  await reply(ui.requests[0], 't0');
  ui.advance(3000);
  assert.equal(ui.text('updatedAgo'), '3s ago');

  ui.click('pauseBtn');
  ui.advance(10000);
  assert.equal(ui.text('updatedAgo'), '3s ago', 'paused footer age stays frozen before manual refresh');

  ui.click('refreshNow');
  await reply(ui.requests[1], 't1');
  assert.equal(ui.text('generatedAt'), 't1');
  assert.equal(ui.text('updatedAgo'), '0s ago', 'manual refresh while paused must update footer age once');

  const beforeWait = ui.requests.length;
  ui.advance(2 * pollMs);
  assert.equal(ui.text('updatedAgo'), '0s ago', 'manual refresh while paused must not restart freshness timer');
  assert.equal(ui.requests.length, beforeWait, 'manual refresh while paused must not restart polling timer');

  // Same for #retryNow after a failure while paused.
  ui.click('pauseBtn');
  await reply(ui.requests[2], 't2');
  ui.advance(2000);
  assert.equal(ui.text('updatedAgo'), '2s ago');
  ui.advance(pollMs - 2000);
  ui.requests[3].fail(503);
  await flush();
  ui.advance(1000);
  assert.equal(ui.text('updatedAgo'), '5s ago');

  ui.click('pauseBtn');
  ui.advance(6000);
  ui.click('retryNow');
  await reply(ui.requests[4], 't3');
  assert.ok(!ui.disconnected());
  assert.equal(ui.text('updatedAgo'), '0s ago', 'manual retry while paused must update footer age once');
  const afterRetry = ui.requests.length;
  ui.advance(2 * pollMs);
  assert.equal(ui.text('updatedAgo'), '0s ago', 'manual retry while paused must not restart freshness timer');
  assert.equal(ui.requests.length, afterRetry, 'manual retry while paused must not restart polling timer');
});

test('charts expose role="img", dynamic aria-label summaries, and aria-hidden axis/note text across polls', async () => {
  const ui = openConsole();
  for (const id of ['chGoroutines', 'chHeap', 'chGC', 'chEmit', 'chCard', 'chFailing', 'chDuration']) {
    const svg = ui.chart(id).svg;
    assert.equal(svg.getAttribute('role'), 'img', `${id} SSR must carry role="img"`);
    assert.ok((svg.getAttribute('aria-label') || '').trim().length > 0, `${id} SSR must carry non-empty aria-label`);
  }

  // First poll: plotted charts, collecting state (<2 samples), and off state (null series).
  await reply(
    ui.requests[0],
    't1',
    {
      runtime: {
        ...status.runtime,
        goroutines_series: [10, 30, 20],
        heap_alloc_series: [10 * 1048576, 25 * 1048576],
        gc_rate_series: [1.5],
      },
      throughput: {
        ...status.throughput,
        metric_points_series: [2.0, 5.5, 4.0],
        log_records_series: [1.0, 3.0, 2.5],
      },
      fleet: {
        ...status.fleet,
        failing_series: [0, 2, 1],
        mean_duration_series: [40, 120, 85],
      },
      cardinality: { ...status.cardinality, series: [] },
    }
  );

  assert.equal(
    ui.chart('chGoroutines').svg.getAttribute('aria-label'),
    'Goroutines: goroutines, 3 samples, minimum 10, maximum 30, latest 20'
  );
  assert.equal(
    ui.chart('chHeap').svg.getAttribute('aria-label'),
    'Heap in use: heap, 2 samples, minimum 10M, maximum 25M, latest 25M'
  );
  assert.equal(
    ui.chart('chEmit').svg.getAttribute('aria-label'),
    'Emitted to SDK: metrics/s, 3 samples, minimum 2.0, maximum 5.5, latest 4.0; logs/s, 3 samples, minimum 1.0, maximum 3.0, latest 2.5'
  );
  assert.equal(
    ui.chart('chDuration').svg.getAttribute('aria-label'),
    'Mean run duration: mean, 3 samples, minimum 40ms, maximum 120ms, latest 85ms'
  );
  assert.equal(
    ui.chart('chGC').svg.getAttribute('aria-label'),
    'GC rate: collecting, 1 of 2 samples'
  );
  assert.equal(
    ui.chart('chCard').svg.getAttribute('aria-label'),
    'Active series: none yet, or self-observability off'
  );

  const axTexts = ui.chart('chGoroutines').svg.childNodes.filter(n => n.nodeName === 'TEXT');
  assert.equal(axTexts.length, 3);
  for (const ax of axTexts) {
    assert.equal(ax.getAttribute('aria-hidden'), 'true', 'axis text must be aria-hidden');
  }
  const gcNotes = ui.chart('chGC').svg.childNodes.filter(n => n.nodeName === 'TEXT');
  assert.equal(gcNotes.length, 1);
  assert.equal(gcNotes[0].getAttribute('aria-hidden'), 'true', 'collecting note must be aria-hidden');
  const cardNotes = ui.chart('chCard').svg.childNodes.filter(n => n.nodeName === 'TEXT');
  assert.equal(cardNotes.length, 1);
  assert.equal(cardNotes[0].getAttribute('aria-hidden'), 'true', 'off note must be aria-hidden');

  // Second poll: series change -> aria-label updates accordingly.
  ui.advance(pollMs);
  await reply(
    ui.requests[1],
    't2',
    {
      runtime: {
        ...status.runtime,
        goroutines_series: [20, 45],
        gc_rate_series: [1.5, 2.25],
      },
      cardinality: { ...status.cardinality, series: [100, 150, 125] },
    }
  );

  assert.equal(
    ui.chart('chGoroutines').svg.getAttribute('aria-label'),
    'Goroutines: goroutines, 2 samples, minimum 20, maximum 45, latest 45'
  );
  assert.equal(
    ui.chart('chGC').svg.getAttribute('aria-label'),
    'GC rate: gc/s, 2 samples, minimum 1.5, maximum 2.3, latest 2.3'
  );
  assert.equal(
    ui.chart('chCard').svg.getAttribute('aria-label'),
    'Active series: series, 3 samples, minimum 100, maximum 150, latest 125'
  );
});

test('sparklines in rebuildThrottle and collectorRow match Go wording, handle <2 samples, and do not pollute applyFilter()', async () => {
  const ui = openConsole();
  await reply(ui.requests[0], 't1', {
    tenants: [{
      tenant_id: 'tenant-a',
      enabled_count: 2,
      collectors: [
        {
          name: 'devices',
          enabled: true,
          has_run: true,
          last_success: true,
          interval_seconds: 300,
          runs: 3,
          success_rate_pct: 100,
          last_duration_ms: 42,
          duration_ms_series: [40, 44, 42],
          outcome_series: [true, true, true],
        },
        {
          name: 'users',
          enabled: true,
          has_run: true,
          last_success: true,
          interval_seconds: 300,
          runs: 1,
          success_rate_pct: 100,
          last_duration_ms: 12,
          duration_ms_series: [12],
          outcome_series: [true],
        },
      ],
      rate_limits: [
        {
          workload: 'reporting',
          limit_per_sec: 0.5,
          burst: 5,
          tokens_available: 2.5,
          headroom_pct: 50,
          headroom_series: [100, 80, 50],
        },
        {
          workload: 'ipc',
          limit_per_sec: 1,
          burst: 5,
          tokens_available: 5,
          headroom_pct: 100,
          headroom_series: [100],
        },
        {
          workload: 'audit',
          limit_per_sec: 1,
          burst: 5,
          tokens_available: 5,
          headroom_pct: 100,
          headroom_series: [],
        },
      ],
    }],
  });

  const throttleRows = findRows(ui.node('throttle'));
  assert.equal(throttleRows.length, 3);

  const repSpark = throttleRows[0].childNodes[5].querySelector('svg');
  assert.ok(repSpark, 'reporting throttle row must have sparkline SVG');
  assert.equal(repSpark.getAttribute('role'), 'img');
  assert.equal(repSpark.hasAttribute('aria-hidden'), false);
  assert.equal(
    repSpark.getAttribute('aria-label'),
    'first 100%, latest 50%, minimum 50%, maximum 100%'
  );

  for (const idx of [1, 2]) {
    const cell = throttleRows[idx].childNodes[5];
    assert.equal(cell.querySelector('svg'), null, `short throttle row ${idx} must not render sparkline SVG`);
    const sr = cell.querySelector('.sr-only');
    assert.ok(sr, `short throttle row ${idx} must render .sr-only fallback`);
    assert.equal(sr.textContent, 'no trend yet');
  }

  const colRows = findRows(ui.node('tenants'));
  assert.equal(colRows.length, 2);
  const devSpark = colRows[0].childNodes[8].querySelector('.spark');
  assert.ok(devSpark, 'devices collector row must have duration sparkline');
  assert.equal(devSpark.getAttribute('role'), 'img');
  assert.equal(devSpark.hasAttribute('aria-hidden'), false);
  assert.equal(
    devSpark.getAttribute('aria-label'),
    'first 40ms, latest 42ms, minimum 40ms, maximum 44ms'
  );

  const usrCell = colRows[1].childNodes[8];
  assert.equal(usrCell.querySelector('.spark'), null, 'collector with <2 samples must not render sparkline');
  assert.equal(usrCell.querySelector('.sr-only'), null, 'collector with <2 samples must not render throttle fallback');

  // Filter matching must ignore aria-label text on sparklines.
  ui.setFilter('minimum');
  assert.equal(ui.applyFilter(), '0 of 2');
  ui.setFilter('latest');
  assert.equal(ui.applyFilter(), '0 of 2');
  ui.setFilter('devices');
  assert.equal(ui.applyFilter(), '1 of 2');
});

test('rebuildThrottle renders severity glyphs matching headroom thresholds and updates them across polls', async () => {
  const ui = openConsole();
  const checkHeadroomCell = (row, wantClass, wantText, wantGlyphHref) => {
    const cell = row.childNodes[4];
    assert.equal(cell.className, `num ${wantClass}`);
    assert.equal(cell.textContent, wantText);
    const svg = cell.querySelector('svg');
    if (wantGlyphHref == null) {
      assert.equal(svg, null, `${wantClass} row must not render a severity glyph`);
      return;
    }
    assert.ok(svg, `${wantClass} row must render a severity glyph`);
    assert.equal(svg.getAttribute('class'), 'gl');
    assert.equal(svg.getAttribute('aria-hidden'), 'true');
    assert.equal(cell.childNodes[0], svg, 'glyph must precede the percentage text');
    const use = svg.querySelector('use');
    assert.ok(use, 'glyph svg must contain <use>');
    assert.equal(use.getAttribute('href'), wantGlyphHref);
  };

  await reply(ui.requests[0], 't1', {
    tenants: [{
      tenant_id: 'tenant-a',
      rate_limits: [
        { workload: 'ok-high', limit_per_sec: 1, burst: 10, tokens_available: 10, headroom_pct: 100 },
        { workload: 'ok-edge', limit_per_sec: 1, burst: 10, tokens_available: 6.01, headroom_pct: 60.1 },
        { workload: 'warn-top', limit_per_sec: 1, burst: 10, tokens_available: 6, headroom_pct: 60 },
        { workload: 'warn-low', limit_per_sec: 1, burst: 10, tokens_available: 2, headroom_pct: 20 },
        { workload: 'crit-edge', limit_per_sec: 1, burst: 10, tokens_available: 1.99, headroom_pct: 19.9 },
        { workload: 'crit-zero', limit_per_sec: 1, burst: 10, tokens_available: 0, headroom_pct: 0 },
      ],
    }],
  });

  let rows = findRows(ui.node('throttle'));
  assert.equal(rows.length, 6);
  checkHeadroomCell(rows[0], 'hr-ok', '100%', null);
  checkHeadroomCell(rows[1], 'hr-ok', '60%', null);
  checkHeadroomCell(rows[2], 'hr-warn', '60%', '#i-warning');
  checkHeadroomCell(rows[3], 'hr-warn', '20%', '#i-warning');
  checkHeadroomCell(rows[4], 'hr-err', '20%', '#i-warning-circle');
  checkHeadroomCell(rows[5], 'hr-err', '0%', '#i-warning-circle');

  // Second poll transitions each band so morphChildren adds, swaps, and removes glyphs.
  ui.advance(pollMs);
  await reply(ui.requests[1], 't2', {
    tenants: [{
      tenant_id: 'tenant-a',
      rate_limits: [
        { workload: 'ok-high', limit_per_sec: 1, burst: 10, tokens_available: 5, headroom_pct: 50 },
        { workload: 'ok-edge', limit_per_sec: 1, burst: 10, tokens_available: 1, headroom_pct: 10 },
        { workload: 'warn-top', limit_per_sec: 1, burst: 10, tokens_available: 9, headroom_pct: 90 },
        { workload: 'warn-low', limit_per_sec: 1, burst: 10, tokens_available: 1.5, headroom_pct: 15 },
        { workload: 'crit-edge', limit_per_sec: 1, burst: 10, tokens_available: 4, headroom_pct: 40 },
        { workload: 'crit-zero', limit_per_sec: 1, burst: 10, tokens_available: 8, headroom_pct: 80 },
      ],
    }],
  });

  rows = findRows(ui.node('throttle'));
  assert.equal(rows.length, 6);
  checkHeadroomCell(rows[0], 'hr-warn', '50%', '#i-warning');
  checkHeadroomCell(rows[1], 'hr-err', '10%', '#i-warning-circle');
  checkHeadroomCell(rows[2], 'hr-ok', '90%', null);
  checkHeadroomCell(rows[3], 'hr-err', '15%', '#i-warning-circle');
  checkHeadroomCell(rows[4], 'hr-warn', '40%', '#i-warning');
  checkHeadroomCell(rows[5], 'hr-ok', '80%', null);
});

test('rebuildThrottle renders muted empty state when no tenant has rate limits and swaps across polls', async () => {
  const emptyLine = 'No throttle buckets in use yet.';
  const throttleSection = page.match(/<div id="throttle"[^>]*>([\s\S]*?)<\/div>/);
  assert.ok(throttleSection, 'SSR page must include #throttle');
  assert.match(throttleSection[1], /<p class="muted">No throttle buckets in use yet\.<\/p>/, 'SSR #throttle must show muted empty state');

  const ui = openConsole();

  // Initial poll with a tenant that has no rate-limit buckets renders the muted empty line.
  await reply(ui.requests[0], 't1', {
    tenants: [{ tenant_id: 'tenant-a', rate_limits: [] }],
  });
  let throttle = ui.node('throttle');
  assert.equal(findRows(throttle).length, 0);
  assert.equal(throttle.childNodes.length, 1);
  assert.equal(throttle.childNodes[0].nodeName, 'P');
  assert.equal(throttle.childNodes[0].className, 'muted');
  assert.equal(throttle.childNodes[0].textContent, emptyLine);
  const firstEmptyNode = throttle.childNodes[0];

  // Steady empty poll preserves the same muted node via morphChildren.
  ui.advance(pollMs);
  await reply(ui.requests[1], 't2', { tenants: [] });
  assert.equal(throttle.childNodes.length, 1);
  assert.equal(throttle.childNodes[0], firstEmptyNode, 'morphChildren must preserve unchanged empty-state node');

  // Empty -> rows replaces the muted line with the throttle heading and table.
  ui.advance(pollMs);
  await reply(ui.requests[2], 't3', {
    tenants: [
      { tenant_id: 'tenant-idle', rate_limits: [] },
      {
        tenant_id: 'tenant-a',
        rate_limits: [{
          workload: 'reporting',
          limit_per_sec: 0.5,
          burst: 5,
          tokens_available: 4,
          headroom_pct: 80,
          headroom_series: [100, 80],
        }],
      },
    ],
  });
  assert.equal(findRows(throttle).length, 1);
  assert.equal(throttle.querySelector('.muted'), null, 'muted empty state must disappear when rate limits exist');
  assert.equal(throttle.childNodes.filter(n => n.nodeName === 'H3').length, 1);

  // Rows -> empty replaces the throttle table with the muted empty line.
  ui.advance(pollMs);
  await reply(ui.requests[3], 't4', {
    tenants: [{ tenant_id: 'tenant-a', rate_limits: [] }],
  });
  assert.equal(findRows(throttle).length, 0);
  assert.equal(throttle.childNodes.length, 1);
  assert.equal(throttle.childNodes[0].nodeName, 'P');
  assert.equal(throttle.childNodes[0].className, 'muted');
  assert.equal(throttle.childNodes[0].textContent, emptyLine);

  // Empty -> rows again restores the throttle table cleanly.
  ui.advance(pollMs);
  await reply(ui.requests[4], 't5', {
    tenants: [{
      tenant_id: 'tenant-b',
      rate_limits: [{
        workload: 'ipc',
        limit_per_sec: 1,
        burst: 5,
        tokens_available: 3,
        headroom_pct: 60,
        headroom_series: [80, 60],
      }],
    }],
  });
  assert.equal(findRows(throttle).length, 1);
  assert.equal(throttle.querySelector('.muted'), null, 'muted empty state must disappear on empty -> rows');
  assert.equal(throttle.childNodes.filter(n => n.nodeName === 'H3').length, 1);
});

test('applyFilter excludes .ocount failure tallies on first load and after live polls', async () => {
  const ui = openConsole();
  const ssrHealthy = fakeEl('tr', null,
    fakeEl('td', null, fakeEl('code', null, fakeText('users'))),
    fakeEl('td', { class: 'sans' },
      fakeEl('span', { class: 'badge ok', 'data-state': 'healthy' }, fakeText('healthy')),
      fakeEl('span', { class: 'sub' }, fakeText('running · via graph')),
    ),
    fakeEl('td', { class: 'recent' },
      fakeEl('span', { class: 'outcome' }, fakeEl('i', null), fakeEl('i', null)),
      fakeEl('span', { class: 'ocount' }, fakeText('0 of 5 failed')),
    ),
    fakeEl('td', { class: 'err' }, fakeEl('span', { class: 'muted' }, fakeText('—'))),
  );
  const ssrFailed = fakeEl('tr', { class: 't2o-row--alert' },
    fakeEl('td', null, fakeEl('code', null, fakeText('signins'))),
    fakeEl('td', { class: 'sans' },
      fakeEl('span', { class: 'badge err', 'data-state': 'failed' }, fakeText('failed')),
      fakeEl('span', { class: 'sub' }, fakeText('source_error · via graph')),
    ),
    fakeEl('td', { class: 'recent' },
      fakeEl('span', { class: 'outcome' }, fakeEl('i', { class: 'f' })),
      fakeEl('span', { class: 'ocount' }, fakeText('1 of 5 failed')),
    ),
    fakeEl('td', { class: 'err' }, fakeText('upstream error')),
  );
  ui.node('tenants').replaceChildren(
    fakeEl('table', { class: 'ctable' }, fakeEl('tbody', null, ssrHealthy, ssrFailed)),
  );

  // First load: filtering "failed" excludes healthy row's "0 of 5 failed" (.ocount).
  ui.setFilter('failed');
  assert.equal(ui.applyFilter(), '1 of 2');
  assert.equal(ssrHealthy.style.display, 'none', 'healthy SSR row with .ocount "0 of 5 failed" must hide');
  assert.equal(ssrFailed.style.display, '', 'failed SSR row must stay visible');

  // After a live poll: rebuildTenants + applyFilter keeps only the failed row visible.
  await reply(ui.requests[0], 't1', {
    tenants: [{
      tenant_id: 'tenant-a',
      enabled_count: 2,
      failing_count: 1,
      collectors: [
        {
          name: 'users',
          enabled: true,
          has_run: true,
          last_success: true,
          interval_seconds: 300,
          runs: 5,
          success_rate_pct: 100,
          last_duration_ms: 15,
          outcome_series: [true, true, true, true, true],
          transport: 'graph',
          availability: { state: 'healthy', reason: 'running', transport: 'graph', limitations: [], missing_capabilities: [] },
        },
        {
          name: 'signins',
          enabled: true,
          has_run: true,
          last_success: false,
          interval_seconds: 300,
          runs: 5,
          failures: 1,
          success_rate_pct: 80,
          last_duration_ms: 25,
          outcome_series: [true, true, true, true, false],
          last_error: 'upstream error',
          transport: 'graph',
          availability: { state: 'failed', reason: 'source_error', transport: 'graph', limitations: [], missing_capabilities: [] },
        },
      ],
    }],
  });

  const polledRows = findRows(ui.node('tenants'));
  assert.equal(polledRows.length, 2);
  assert.equal(ui.text('filterCount'), '1 of 2');
  assert.equal(polledRows[0].style.display, 'none', 'healthy polled row with "0 of 5 failed" must hide');
  assert.equal(polledRows[1].style.display, '', 'failed polled row must stay visible');

  ui.setFilter('');
  assert.equal(ui.applyFilter(), '2 of 2');
  assert.equal(polledRows[0].style.display, '');
  assert.equal(polledRows[1].style.display, '');
});

test('applyFilter excludes empty-tenant placeholder rows from counts and hides them on non-empty queries', async () => {
  const ui = openConsole();
  const ssrPlaceholder = fakeEl('tr', { 'data-placeholder': 'true' },
    fakeEl('td', { colspan: '11', class: 'muted' }, fakeText('No collectors registered or skipped for this tenant.')),
  );
  const ssrCollector = fakeEl('tr', null,
    fakeEl('td', null, fakeEl('code', null, fakeText('devices'))),
    fakeEl('td', { class: 'sans' }, fakeEl('span', { class: 'badge ok', 'data-state': 'healthy' }, fakeText('healthy'))),
  );
  ui.node('tenants').replaceChildren(
    fakeEl('table', { class: 'ctable' }, fakeEl('tbody', null, ssrPlaceholder)),
    fakeEl('table', { class: 'ctable' }, fakeEl('tbody', null, ssrCollector)),
  );

  // SSR empty query: placeholder visible, excluded from N of M.
  assert.equal(ui.applyFilter(), '1 of 1');
  assert.equal(ssrPlaceholder.style.display, '');
  assert.equal(ssrCollector.style.display, '');

  // SSR non-empty query matching placeholder text: placeholder hidden, count stays 0 of 1.
  ui.setFilter('no collectors');
  assert.equal(ui.applyFilter(), '0 of 1');
  assert.equal(ssrPlaceholder.style.display, 'none');
  assert.equal(ssrCollector.style.display, 'none');

  // After a live poll with one empty tenant and two real collectors.
  ui.setFilter('');
  await reply(ui.requests[0], 't1', {
    tenants: [
      { tenant_id: 'empty-tenant', collectors: [] },
      {
        tenant_id: 'active-tenant',
        enabled_count: 2,
        collectors: [
          { name: 'devices', enabled: true, has_run: true, last_success: true, interval_seconds: 300, runs: 1, success_rate_pct: 100 },
          { name: 'groups', enabled: true, has_run: true, last_success: true, interval_seconds: 300, runs: 1, success_rate_pct: 100 },
        ],
      },
    ],
  });

  const rows = findRows(ui.node('tenants'));
  assert.equal(rows.length, 3);
  assert.equal(rows[0].getAttribute('data-placeholder'), 'true');
  assert.equal(ui.text('filterCount'), '2 of 2');
  assert.equal(rows[0].style.display, '', 'placeholder must stay visible when query is empty');

  ui.setFilter('no collectors');
  assert.equal(ui.applyFilter(), '0 of 2');
  assert.equal(rows[0].style.display, 'none', 'placeholder must hide when query is non-empty');

  ui.setFilter('devices');
  assert.equal(ui.applyFilter(), '1 of 2');
  assert.equal(rows[0].style.display, 'none');
  assert.equal(rows[1].style.display, '');
  assert.equal(rows[2].style.display, 'none');

  ui.setFilter('');
  assert.equal(ui.applyFilter(), '2 of 2');
  assert.equal(rows[0].style.display, '');
});

test('rebuildTenants renders missing_capabilities on enabled, covered, and skipped rows', async () => {
  const ui = openConsole();
  await reply(ui.requests[0], 't1', {
    tenants: [{
      tenant_id: 'tenant-a',
      enabled_count: 2,
      covered_count: 1,
      skipped_count: 1,
      collectors: [
        {
          name: 'enabled-blocked',
          enabled: true,
          transport: 'graph',
          availability: {
            state: 'blocked',
            reason: 'permission_denied',
            transport: 'graph',
            limitations: ['partial_scope'],
            missing_capabilities: ['a', 'b'],
          },
        },
        {
          name: 'enabled-missing-only',
          enabled: true,
          transport: 'graph',
          availability: {
            state: 'blocked',
            reason: '',
            transport: 'graph',
            limitations: [],
            missing_capabilities: ['a', 'b'],
          },
        },
        {
          name: 'covered-missing',
          enabled: false,
          transport: 'graph',
          covered_by: { collector: 'blob-twin', transport: 'blob' },
          availability: {
            state: 'covered',
            reason: 'covered_by_alternative',
            transport: 'graph',
            limitations: [],
            missing_capabilities: ['a', 'b'],
          },
        },
        {
          name: 'skipped-missing',
          enabled: false,
          transport: 'graph',
          availability: {
            state: 'blocked',
            reason: 'license_unavailable',
            transport: 'graph',
            limitations: [],
            missing_capabilities: ['a', 'b'],
          },
        },
      ],
    }],
  });

  const rows = findRows(ui.node('tenants'));
  assert.equal(rows.length, 4);
  assert.ok(rows[0].childNodes[1].textContent.includes('permission denied · partial scope · missing: a, b · via graph'));
  assert.equal(rows[1].childNodes[1].querySelector('.sub').textContent, 'missing: a, b · via graph');
  assert.ok(rows[2].childNodes[2].textContent.includes('covered by alternative · missing: a, b'));
  assert.equal(rows[3].childNodes[2].textContent, 'license unavailable · missing: a, b · via graph');

  ui.setFilter('missing: a, b');
  assert.equal(ui.applyFilter(), '4 of 4');
});

test('JS formatters match Go formatting across edge cases', () => {
  const ui = openConsole();

  assert.equal(ui.formatCost(1234567, 'USD'), 'USD 1.234567');
  assert.equal(ui.formatCost(0, 'USD'), 'USD 0.000000');
  assert.equal(ui.formatCost(-500000, 'USD'), 'USD -0.500000');
  assert.equal(ui.formatCost(-1234567, 'GBP'), 'GBP -1.234567');
  assert.equal(ui.formatCost(-0, 'USD'), 'USD 0.000000');
  assert.equal(ui.formatCost(1234567890123, 'USD'), 'USD 1,234,567.890123');
  assert.equal(ui.formatCost(1234567, ''), '1.234567');
  assert.equal(ui.formatCost(-42, '  '), '-0.000042');

  assert.equal(ui.formatBytes(0), '0 B');
  assert.equal(ui.formatBytes(512), '512 B');
  assert.equal(ui.formatBytes(1023), '1023 B');
  assert.equal(ui.formatBytes(1024), '1K (1,024 B)');
  assert.equal(ui.formatBytes(1572864), '1M (1,572,864 B)');
  assert.equal(ui.formatBytes(1073741824), '1G (1,073,741,824 B)');
  assert.equal(ui.formatBytes(1125899906842624), '1P (1,125,899,906,842,624 B)');

  assert.equal(ui.formatCount(0), '0');
  assert.equal(ui.formatCount(999), '999');
  assert.equal(ui.formatCount(1000), '1,000');
  assert.equal(ui.formatCount(1572864), '1,572,864');
  assert.equal(ui.formatCount(-12345), '-12,345');

  assert.equal(ui.formatToken('waiting_for_first_success'), 'waiting for first success');
  assert.equal(ui.formatToken('healthy_empty'), 'healthy empty');
  assert.equal(ui.formatToken('steady_state'), 'steady state');
  assert.equal(ui.formatToken('shutdown_failed'), 'shutdown failed');
  assert.equal(ui.formatToken(''), '');
  assert.equal(ui.formatToken(null), '');

  assert.equal(ui.formatInterval(0), '0s');
  assert.equal(ui.formatInterval(-30), '-30s');
  assert.equal(ui.formatInterval(-300), '-5m');
  assert.equal(ui.formatInterval(30), '30s');
  assert.equal(ui.formatInterval(60), '1m');
  assert.equal(ui.formatInterval(90), '1m30s');
  assert.equal(ui.formatInterval(300), '5m');
  assert.equal(ui.formatInterval(3600), '1h');
  assert.equal(ui.formatInterval(5400), '1h30m');
  assert.equal(ui.formatInterval(3605), '1h5s');
  assert.equal(ui.formatInterval(90000), '25h');

  assert.equal(ui.formatDurationMs(-5), '0ms');
  assert.equal(ui.formatDurationMs(0), '0ms');
  assert.equal(ui.formatDurationMs(250), '250ms');
  assert.equal(ui.formatDurationMs(999), '999ms');
  assert.equal(ui.formatDurationMs(1000), '1.0s');
  assert.equal(ui.formatDurationMs(1500), '1.5s');
  assert.equal(ui.formatDurationMs(14523), '14.5s');
  assert.equal(ui.formatDurationMs(14550), '14.6s');
});

test('SSR-to-poll parity keeps formatted cost, bytes, counts, durations, and state tokens with zero flicker', async () => {
  const ui = openConsole({ pageHtml: richPage });
  const ssrCostProjected = ui.text('costProjected');
  const ssrCostInterval = ui.text('costInterval');
  const ssrCostBudget = ui.text('costBudget');
  const ssrCostBudgetDetail = ui.text('costBudgetDetail');
  const ssrMetricBytes = ui.text('capacityMetricBytes');
  const ssrMetricRetries = ui.text('capacityMetricRetries');
  const ssrLogBytes = ui.text('capacityLogBytes');
  const ssrLogRetries = ui.text('capacityLogRetries');
  const ssrCardTotal = ui.text('cardTotalSeries');
  const ssrCardLimit = ui.text('cardPerMetricLimit');

  assert.match(ssrCostProjected, /^GBP \d+\.\d{6}$/, `SSR costProjected = ${ssrCostProjected}`);
  assert.match(ssrCostInterval, /^GBP \d+\.\d{6}$/, `SSR costInterval = ${ssrCostInterval}`);
  assert.ok(ssrCostBudgetDetail.startsWith('recurring steady state only · '), `SSR costBudgetDetail = ${ssrCostBudgetDetail}`);
  assert.equal(ssrCostBudgetDetail.includes('microunits'), false);
  assert.equal(ssrMetricBytes, '1M (1,573,888 B)');
  assert.equal(ssrMetricRetries, '1,200');
  assert.equal(ssrLogBytes, '2K (2,048 B)');
  assert.equal(ssrCardTotal, '1,500');
  assert.equal(ssrCardLimit, '2,000');
  assert.ok(richPage.includes('last failure 2026-07-26T10:01:00Z &middot; shutdown failed'));
  assert.ok(richPage.includes('Per-metric series limit (per_metric_limit)'));
  assert.ok(richPage.includes('series limit per metric'));

  // First live poll with the identical snapshot must produce identical formatted strings.
  await reply(ui.requests[0], richStatus.generated_at, richStatus, richCardinality);
  assert.equal(ui.text('costProjected'), ssrCostProjected);
  assert.equal(ui.text('costInterval'), ssrCostInterval);
  assert.equal(ui.text('costBudget'), ssrCostBudget);
  assert.equal(ui.text('costBudgetDetail'), ssrCostBudgetDetail);
  assert.equal(ui.text('capacityMetricBytes'), ssrMetricBytes);
  assert.equal(ui.text('capacityMetricRetries'), ssrMetricRetries);
  assert.equal(ui.text('capacityLogBytes'), ssrLogBytes);
  assert.equal(ui.text('capacityLogRetries'), ssrLogRetries);
  assert.equal(ui.text('cardTotalSeries'), ssrCardTotal);
  assert.equal(ui.text('cardPerMetricLimit'), ssrCardLimit);
  assert.equal(ui.text('metricDeliveryAttempts'), '1,200');
  assert.equal(ui.text('metricDeliveryLastFailure'), 'last failure 2026-07-26T10:01:00Z · shutdown failed');
  assert.equal(ui.text('ruReadiness'), 'ready');

  const volCells = findRows(ui.node('capacityVolumeBody'))[0].childNodes.map(td => td.textContent);
  assert.deepEqual(volCells, ['tenant-a', 'devices', 'graph', 'steady state', '13,345', '24,456', '35,567']);

  const costCells = findRows(ui.node('capacityCostBody'))[0].childNodes.map(td => td.textContent);
  assert.equal(costCells[3], 'steady state');
  assert.match(costCells[5], /^(?:\d+ B|\d+[KMGTP] \([\d,]+ B\))$/);
  assert.match(costCells[6], /^GBP \d+\.\d{6}$/);
  assert.match(costCells[7], /^GBP \d+\.\d{6}$/);

  const tenantRows = findRows(ui.node('tenants'));
  assert.equal(tenantRows.length, 2);
  const devicesBadge = tenantRows[0].childNodes[1].querySelector('.badge');
  assert.equal(devicesBadge.getAttribute('data-state'), 'healthy_empty');
  assert.equal(devicesBadge.textContent, 'healthy empty');
  assert.equal(tenantRows[0].childNodes[2].textContent, '1h');
  const riskBadge = tenantRows[1].childNodes[1].querySelector('.badge');
  assert.equal(riskBadge.getAttribute('data-state'), 'limited');
  assert.equal(riskBadge.textContent, 'limited');
  assert.ok(tenantRows[1].childNodes[1].textContent.includes('partial license · risky users · missing: entra_p2'));

  // Second poll with varied intervals, durations, cost values, and readiness confirms live formatting.
  ui.advance(pollMs);
  await reply(ui.requests[1], 't2', {
    ...richStatus,
    readiness: { ready: false, state: 'no_working_tenants', reason: 'no configured tenant has working collectors' },
    capacity: {
      volume: [{
        tenant_id: 'tenant-a',
        collector: 'entra.signins',
        ingest_transport: 'graph',
        traffic_class: 'cold_start_backfill',
        source_records: 50000,
        metric_points: 1000,
        log_points: 2000000,
      }],
      transport: {
        metrics: { transmitted_payload_bytes: 1572864, retry_attempts: 42 },
        logs: { transmitted_payload_bytes: 512, retry_attempts: 1001 },
      },
      cost: {
        currency: 'USD',
        version: 'v2',
        source: 'finops',
        effective_at: '2026-07-26T00:00:00Z',
        period: '24h',
        interval_microunits: 1234567,
        projected_period_microunits: 2500000,
        budget_microunits: 5000000,
        budget_ratio: 0.5,
        rows: [{
          tenant_id: 'tenant-a',
          collector: 'entra.signins',
          ingest_transport: 'graph',
          traffic_class: 'cold_start_backfill',
          attribution: 'estimated',
          allocated_payload_bytes: 1572864,
          interval_microunits: 1234567,
          projected_period_microunits: 2500000,
        }],
      },
    },
    tenants: [{
      tenant_id: 'tenant-a',
      enabled_count: 2,
      collectors: [
        {
          name: 'entra.signins',
          enabled: true,
          has_run: true,
          last_success: true,
          interval_seconds: 5400,
          runs: 2500,
          failures: 0,
          success_rate_pct: 100,
          last_duration_ms: 14523,
          availability: { state: 'healthy_empty', reason: 'empty', transport: 'graph', limitations: [], missing_capabilities: [] },
        },
        {
          name: 'entra.devices',
          enabled: true,
          has_run: true,
          last_success: false,
          interval_seconds: 300,
          runs: 10,
          failures: 1,
          success_rate_pct: 90,
          last_duration_ms: 250,
          availability: { state: 'startup_failed', reason: 'graph_client_initialization_failed', transport: 'graph', limitations: [], missing_capabilities: [] },
        },
      ],
    }],
  }, richCardinality);

  assert.equal(ui.text('ruReadiness'), 'no working tenants');
  assert.equal(ui.text('readinessBadge'), 'no working tenants');
  assert.equal(ui.text('capacityMetricBytes'), '1M (1,572,864 B)');
  assert.equal(ui.text('capacityLogBytes'), '512 B');
  assert.equal(ui.text('capacityLogRetries'), '1,001');
  assert.equal(ui.text('costProjected'), 'USD 2.500000');
  assert.equal(ui.text('costInterval'), 'USD 1.234567');
  assert.equal(ui.text('costBudgetDetail'), 'recurring steady state only · USD 2.500000 / USD 5.000000');
  assert.deepEqual(
    findRows(ui.node('capacityVolumeBody'))[0].childNodes.map(td => td.textContent),
    ['tenant-a', 'entra.signins', 'graph', 'cold start backfill', '50,000', '1,000', '2,000,000']
  );
  assert.deepEqual(
    findRows(ui.node('capacityCostBody'))[0].childNodes.map(td => td.textContent),
    ['tenant-a', 'entra.signins', 'graph', 'cold start backfill', 'estimated', '1M (1,572,864 B)', 'USD 1.234567', 'USD 2.500000']
  );
  const rows2 = findRows(ui.node('tenants'));
  assert.equal(rows2[0].childNodes[1].querySelector('.badge').getAttribute('data-state'), 'healthy_empty');
  assert.equal(rows2[0].childNodes[1].querySelector('.badge').textContent, 'healthy empty');
  assert.equal(rows2[0].childNodes[2].textContent, '1h30m');
  assert.equal(rows2[0].childNodes[4].textContent, '2,500');
  assert.equal(rows2[0].childNodes[7].textContent, '14.5s');
  assert.equal(rows2[1].childNodes[1].querySelector('.badge').getAttribute('data-state'), 'startup_failed');
  assert.equal(rows2[1].childNodes[1].querySelector('.badge').textContent, 'startup failed');
  assert.equal(rows2[1].childNodes[2].textContent, '5m');
  assert.equal(rows2[1].childNodes[7].textContent, '250ms');
});
