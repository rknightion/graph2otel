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
function openConsole() {
  const requests = [], timers = new Map(), nodes = new Map();
  let now = 0, timerId = 0;
  for (const id of ['pauseBtn', 'refreshNow', 'retryNow', 'generatedAt', 'updatedAgo', 'staleBanner', 'staleMsg']) {
    const markup = page.match(new RegExp(`<[^>]+ id="${id}"[^>]*>([^<]*)`));
    assert.ok(markup, `page is missing #${id}`);
    nodes.set(id, Object.assign(new EventTarget(), { textContent: markup[1], className: '' }));
  }
  const browser = {
    window: new EventTarget(),
    document: {
      getElementById: id => nodes.get(id) ?? null,
      querySelector: () => null,
      querySelectorAll: () => [],
    },
    localStorage: { getItem: () => null },
    location: { hash: '' },
    Date: class extends Date { static now() { return now; } },
    fetch(url) {
      assert.equal(url, '/api/status.json');
      const headers = deferred(), body = deferred();
      requests.push({
        sendHeaders: () => headers.resolve({ ok: true, json: () => body.promise }),
        sendBody: generated_at => body.resolve({ ...status, generated_at }),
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
  for (const [, script] of page.matchAll(/<script>([\s\S]*?)<\/script>/g)) {
    runInNewContext(script, browser);
  }
  return {
    requests,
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

async function reply(request, stamp) {
  request.sendHeaders();
  request.sendBody(stamp);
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
