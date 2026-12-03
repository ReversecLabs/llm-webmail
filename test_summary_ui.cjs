const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');

(async () => {
  let options, response, failConnection = false;
  vm.runInNewContext(fs.readFileSync(`${__dirname}/static/main.js`, 'utf8'), {
    Vue: {createApp: value => {options = value; return {mount() {}};}},
    showdown: {Converter: function () {}}, modelAdministration: {}, Response,
    fetch: async () => {if (failConnection) throw new Error('offline'); return response;},
  });
  const cases = [
    [503, {error: 'model_unavailable', message: 'Gemini is unavailable. Select another model.'}, /Gemini is unavailable/],
    [429, {error: 'provider_rate_limited', message: 'Provider capacity limit.'}, /Provider capacity limit/],
    [429, {error: 'quota_exceeded', limit: 20}, /Webmail daily limit reached \(20\)/],
    [401, {error: 'auth_required'}, /session has expired/],
    [502, '<html>upstream error</html>', /HTTP 502/],
    [200, {}, /empty or invalid/],
    [200, {summary: 'Actual summary'}, null],
  ];
  for (const [status, body, expected] of cases) {
    response = new Response(typeof body === 'string' ? body : JSON.stringify(body), {status});
    const state = {...options.data(), ...options.methods, inboxSummary: 'Stale summary', fetchQuota: async () => {}};
    await state.summarizeInbox();
    assert.equal(state.loading, false);
    if (expected) {assert.match(state.summaryError, expected); assert.equal(state.inboxSummary, '');}
    else {assert.equal(state.inboxSummary, 'Actual summary'); assert.equal(state.summaryError, '');}
  }
  failConnection = true;
  const state = {...options.data(), ...options.methods, inboxSummary: 'Stale summary'};
  await state.summarizeInbox();
  assert.match(state.summaryError, /connection failed/);
  assert.equal(state.inboxSummary, '');
  assert.equal(state.loading, false);
  console.log('8 summary UI cases passed');
})().catch(error => {console.error(error); process.exitCode = 1;});
