// The installed extension owns the site list. Ports and paths are checked again
// here because match patterns alone can cover more than one port or URL suffix.
importScripts('sites.js');
const hostName = 'org.deviceproof.agent';
const pending = new Map();
let host;
let sequence = 0;
let idleTimer;

function finish(id, result) {
    const item = pending.get(id);
    if (!item) return;
    clearTimeout(item.timer);
    pending.delete(id);
    item.resolve(result);
    if (!pending.size) {
        clearTimeout(idleTimer);
        idleTimer = setTimeout(() => {
            if (!pending.size && host) {
                host.disconnect();
                host = null;
            }
        }, 30000);
    }
}

function connectHost() {
    const port = chrome.runtime.connectNative(hostName);
    port.onMessage.addListener(message => {
        if (port !== host || !Number.isInteger(message?.id)) return;
        finish(message.id, message.error ? {error: message.error} : {data: message.data});
    });
    port.onDisconnect.addListener(() => {
        const reason = chrome.runtime.lastError?.message || '';
        if (port !== host) return;
        host = null;
        const error = /not found|not registered/i.test(reason) ? 'host_missing' :
            /forbidden|not allowed/i.test(reason) ? 'configuration_invalid' : 'disconnected';
        for (const id of pending.keys()) finish(id, {error});
    });
    return port;
}

function requestHost(request) {
    if (pending.size >= 16) return Promise.resolve({error: 'busy'});
    clearTimeout(idleTimer);
    if (!host) host = connectHost();
    const id = ++sequence;
    return new Promise(resolve => {
        const timer = setTimeout(() => {
            if (host) host.disconnect();
            host = null;
            for (const key of pending.keys()) finish(key, {error: 'disconnected'});
        }, request.operation === 'prove' ? 19000 : 5000);
        pending.set(id, {resolve, timer});
        try {
            host.postMessage({...request, id});
        } catch (_) {
            finish(id, {error: 'disconnected'});
        }
    });
}

function base64url(bytes) {
    return btoa(String.fromCharCode(...bytes)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

async function documentContext(sender) {
    if (sender.id !== chrome.runtime.id || sender.frameId !== 0 || !sender.documentId ||
        sender.documentLifecycle !== 'active' || !Number.isInteger(sender.tab?.id) || sender.tab.id < 0 ||
        !sites.origins.includes(sender.origin)) return null;
    const url = new URL(sender.url);
    if (url.origin !== sender.origin || url.username || url.password || !sites.paths.includes(url.pathname)) return null;
    const input = JSON.stringify([sender.id, sender.tab.id, sender.documentId, sender.origin]);
    return base64url(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(input))));
}

async function dispatch(message, sender) {
    if (sender.id === chrome.runtime.id && sender.url === chrome.runtime.getURL('credential.html')) {
        return dialogMessage(message, sender);
    }
    const deviceContext = await documentContext(sender);
    if (!deviceContext) return {error: 'origin_denied'};
    const {operation} = message;
    if (operation === 'password') {
        return promptForLogin(message, sender, deviceContext);
    }
    if (!['health', 'capabilities', 'prove'].includes(operation)) return {error: 'invalid_request'};
    const request = {operation, origin: sender.origin, deviceContext};
    if (operation === 'prove') {
        const claims = message.challenge?.claims;
        if (claims?.protocolVersion !== 2 || claims.origin !== sender.origin ||
            !['login', 'first_bind'].includes(claims.action) || !['password', 'link_qr'].includes(claims.loginMode) ||
            !/^[a-zA-Z0-9_-]{86}$/.test(claims.nonce)) return {error: 'proof_rejected'};
        const nonce = atob(claims.nonce.replace(/-/g, '+').replace(/_/g, '/'));
        if (base64url(Uint8Array.from(nonce.slice(32), ch => ch.charCodeAt(0))) !== deviceContext) {
            return {error: 'proof_rejected'};
        }
        request.challenge = message.challenge;
    }
    const response = await requestHost(request);
    if (response.error) return response;
    const data = response.data;
    if (operation === 'health') return {data: {status: data.status, version: data.version, deviceContext}};
    if (operation === 'prove') return {data: {encapsulatedKey: data.encapsulatedKey, ciphertext: data.ciphertext}};
    return {data: {protocolVersion: data.protocolVersion, proofEncryption: data.proofEncryption,
        firstBindRequiresConfirmation: data.firstBindRequiresConfirmation, deviceKeyStore: data.deviceKeyStore}};
}

chrome.runtime.onMessage.addListener((message, sender, respond) => {
    dispatch(message, sender).then(respond, () => respond({error: 'disconnected'}));
    return true;
});

// The extension form is a separate, non-web-accessible page. Neither the
// login document nor the Native Messaging host is given a password input.
let dialog;
function closeDialog(result) {
    if (!dialog) return;
    const item = dialog;
    dialog = null;
    clearTimeout(item.timer);
    if (item.windowId !== undefined) chrome.windows.remove(item.windowId).catch(() => {});
    item.resolve(result);
}

chrome.windows.onRemoved.addListener(id => {
    if (dialog?.windowId === id) closeDialog({error: 'cancelled'});
});
chrome.tabs.onRemoved.addListener(id => {
    if (dialog?.source === id) closeDialog({error: 'cancelled'});
});
chrome.tabs.onUpdated.addListener((id, change) => {
    if (dialog?.source === id && change.status === 'loading') closeDialog({error: 'cancelled'});
});

async function promptForLogin(message, sender, deviceContext) {
    const {userCode, busiCenterCode, nonce} = message;
    if (!sender.origin.startsWith('http://') || !sender.tab.active || !sites.loginPublicKey ||
        !/^[A-Za-z0-9_-]{43}$/.test(nonce) || ![userCode, busiCenterCode].every(value =>
            typeof value === 'string' && value.trim() && value.length <= 256 && !/[\u0000-\u001f\u202a-\u202e\u2066-\u2069]/.test(value))) {
        return {error: 'invalid_request'};
    }
    if (dialog) return {error: 'busy'};
    const context = {origin: sender.origin, deviceContext, userCode, busiCenterCode, nonce};
    if (message.reset === true) context.reset = true;
    return new Promise(resolve => {
        const item = {source: sender.tab.id, context, resolve};
        dialog = item;
        item.timer = setTimeout(() => closeDialog({error: 'cancelled'}), 115000);
        // Bind the window id before navigating to the privileged form.
        chrome.windows.create({url: 'about:blank', type: 'popup', width: 440, height: context.reset ? 600 : 520}).then(win => {
            if (dialog !== item) return chrome.windows.remove(win.id);
            item.windowId = win.id;
            return chrome.tabs.update(win.tabs[0].id, {url: chrome.runtime.getURL('credential.html')});
        }).catch(() => {
            if (dialog === item) closeDialog({error: 'disconnected'});
        });
    });
}

function dialogMessage(message, sender) {
    if (!dialog || dialog.windowId === undefined || sender.tab?.windowId !== dialog.windowId || sender.frameId !== 0) {
        return {error: 'cancelled'};
    }
    if (message.action === 'context') return {context: dialog.context, publicKey: sites.loginPublicKey};
    if (message.action === 'complete' && typeof message.envelope === 'string' && message.envelope.length <= 8192) {
        closeDialog({data: {envelope: message.envelope}});
    } else {
        closeDialog({error: 'cancelled'});
    }
    return {};
}
