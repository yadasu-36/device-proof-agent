// The hash is only a target for postMessage. Trust the browser's event.origin
// and the paired server signature, never a site supplied in a URL alone.
(() => {
    const channel = 'org.deviceproof.window.v1';
    const bridge = location.pathname === '/bridge';
    const parent = bridge ? window.parent : window.opener;
    const close = () => {
        if (!bridge) window.close();
    };
    function parseIpv4(hostname) {
        const parts = hostname.split('.');
        if (parts.length !== 4) return null;
        const octets = [];
        for (const part of parts) {
            if (!/^(?:0|[1-9]\d{0,2})$/.test(part)) return null;
            const value = Number(part);
            if (value > 255) return null;
            octets.push(value);
        }
        return octets;
    }
    function isLoopbackHost(hostname) {
        if (hostname === 'localhost' || hostname === '[::1]') return true;
        const octets = parseIpv4(hostname);
        return octets !== null && octets[0] === 127;
    }
    function isPrivateLanIpv4(hostname) {
        const octets = parseIpv4(hostname);
        if (!octets) return false;
        const [a, b] = octets;
        return a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168);
    }
    let site;
    let parsed;
    try {
        site = decodeURIComponent(location.hash.slice(1));
        parsed = new URL(site);
    } catch (_) {
        return close();
    }
    if (!parent || parent !== parent.top || !/^https?:\/\//.test(site) || parsed.origin !== site) return close();
    if (bridge) {
        const selfLoopback = location.protocol === 'http:' && isLoopbackHost(location.hostname);
        const loopbackParent = parsed.protocol === 'http:' && isLoopbackHost(parsed.hostname);
        const privateLanParent = selfLoopback && parsed.protocol === 'http:' && isPrivateLanIpv4(parsed.hostname);
        if (window === window.top || parent !== window.top) return;
        if (loopbackParent) {
            if (!window.isSecureContext) return;
        } else if (!privateLanParent) {
            return;
        }
    } else {
        if (window !== window.top) return;
        if (!window.isSecureContext) return close();
    }
    let port;
    let session;
    let waiting = false;
    let cancelled = false;
    const cancel = () => {
        if (cancelled) return;
        cancelled = true;
        session = null;
        window.removeEventListener('message', connect);
        if (port) {
            port.onmessage = null;
            try {
                port.postMessage({error: 'window_cancelled'});
            } catch (_) {
                // Ignore port errors while closing.
            }
        }
        close();
    };
    if (!bridge) document.getElementById('cancel').addEventListener('click', cancel);
    const expired = setTimeout(close, 300000);
    const watch = setInterval(() => { if (parent.closed) close(); }, 500);
    window.addEventListener('pagehide', () => {
        cancelled = true;
        clearInterval(watch);
        clearTimeout(expired);
        window.removeEventListener('message', connect);
        port?.close();
        session = null;
    });
    async function post(path, payload) {
        const response = await fetch(path, {
            method: 'POST', mode: 'same-origin', credentials: 'omit', redirect: 'error',
            headers: {'Content-Type': 'application/json'}, body: JSON.stringify(payload)
        });
        if (response.status === 403) throw new Error('origin_denied');
        if (!response.ok) throw new Error('disconnected');
        return response.json();
    }
    async function request({data: message}) {
        if (cancelled || waiting || !session || !Number.isSafeInteger(message?.id)) return;
        waiting = true;
        const reply = result => {
            waiting = false;
            if (cancelled || !port) return;
            port.postMessage({id: message.id, ...result});
        };
        try {
            switch (message.operation) {
                case 'health': return reply({data: session.health});
                case 'capabilities': return reply({data: session.capabilities});
                case 'prove': {
                    const challenge = message.challenge;
                    if (challenge?.claims?.origin !== site) return reply({error: 'proof_rejected'});
                    const result = await post('/v2/prove', {handle: session.handle, challenge});
                    session = null;
                    return reply(result.error ? {error: result.error} : {data: result.data});
                }
                default: reply({error: 'invalid_request'});
            }
        } catch (_) {
            reply({error: 'disconnected'});
        }
    }
    async function connect(event) {
        if (cancelled || event.source !== parent || event.origin !== site || event.data?.channel !== channel ||
            event.ports.length !== 1 || port) return;
        window.removeEventListener('message', connect);
        port = event.ports[0];
        try {
            const start = await post('/v2/start', {origin: event.origin, path: event.data.path});
            if (cancelled) return;
            if (start.siteContext) {
                const signature = await new Promise((resolve, reject) => {
                    port.onmessage = ({data}) => {
                        port.onmessage = null;
                        if (typeof data?.siteSignature !== 'string' || !data.siteSignature) {
                            reject(new Error('origin_denied'));
                        } else {
                            resolve(data.siteSignature);
                        }
                    };
                    port.postMessage({siteContext: start.siteContext});
                });
                if (cancelled) return;
                session = await post('/v2/authorize', {handle: start.handle, signature});
            } else if (!bridge) {
                session = start;
            } else {
                throw new Error('origin_denied');
            }
            if (cancelled) return;
            port.onmessage = request;
            port.postMessage({ready: true});
        } catch (error) {
            if (!cancelled) {
                port.postMessage({error: error.message === 'origin_denied' ? 'origin_denied' : 'disconnected'});
            }
        }
    }
    window.addEventListener('message', connect);
    parent.postMessage({channel}, site);
})();
