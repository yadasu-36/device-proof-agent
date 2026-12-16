const assert = require('node:assert/strict');
const fs = require('node:fs');
const test = require('node:test');
const vm = require('node:vm');

const script = new vm.Script(fs.readFileSync(require.resolve('../browser/verify.js'), 'utf8'));

// Chrome reports a non-secure context in the loopback frame of a private HTTP page.
function openBridge(site, {secure = false, nested = false} = {}) {
    const messages = [];
    const parent = {postMessage: (message, target) => messages.push({message, target})};
    parent.top = nested ? {} : parent;
    const listeners = {};
    const window = {
        parent, top: parent.top, isSecureContext: secure,
        addEventListener(type, callback) { listeners[type] = callback; },
        removeEventListener(type) { delete listeners[type]; }
    };
    const location = new URL('http://127.0.0.1:47322/bridge#' + encodeURIComponent(site));
    const requests = [];
    const fetch = async (path, options) => {
        requests.push({path, body: JSON.parse(options.body)});
        return {ok: true, json: async () => ({siteContext: 'fixture'})};
    };
    script.runInNewContext({window, location, URL, fetch, setTimeout() {}, setInterval() {}});
    return {parent, messages, listeners, requests};
}

test('private HTTP entry points use their exact browser origin, including the port', () => {
    for (const site of ['http://10.5.1.9', 'http://172.16.0.1:8001', 'http://172.31.9.8:50000', 'http://192.168.9.2:9200']) {
        const {messages} = openBridge(site);
        assert.deepEqual(messages.map(item => item.target), [site]);
    }
    const loopback = 'http://localhost:8012';
    assert.equal(openBridge(loopback, {secure: true}).messages.length, 1);
    assert.equal(openBridge(loopback).messages.length, 0);
});

test('the embedded page excludes nested, public and non-canonical origins', () => {
    assert.equal(openBridge('http://10.1.2.3', {nested: true}).messages.length, 0);
    for (const site of ['http://172.15.1.1', 'http://172.32.0.1', 'http://192.168.1.4.example.test',
        'http://10.0.0.7/', 'http://10.0.0.7:80', 'http://10.0.0.256', 'https://10.0.0.8']) {
        assert.equal(openBridge(site).messages.length, 0, site);
    }
});

test('only the direct parent at the original address can start site verification', async () => {
    const origin = 'http://10.5.1.9:8012';
    const {parent, messages, listeners, requests} = openBridge(origin);
    const replies = [];
    const port = {postMessage: reply => replies.push(reply)};
    const data = {...messages[0].message, path: '/uap/rbac/login/main/index.html'};
    const event = {origin, data, source: parent, ports: [port]};
    await listeners.message({...event, origin: 'http://10.5.1.9:8013'});
    await listeners.message({...event, source: {}});
    assert.equal(requests.length, 0);
    const pending = listeners.message(event);
    await new Promise(resolve => setImmediate(resolve));
    assert.deepEqual(requests, [{path: '/v2/start', body: {origin, path: data.path}}]);
    assert.deepEqual(Object.keys(replies[0]), ['siteContext']);
    port.onmessage({data: {}});
    await pending;
    assert.equal(replies[1].error, 'origin_denied');
    assert.equal(requests.length, 1);
});
