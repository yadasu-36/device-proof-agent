(() => {
    if (window.top !== window) return;
    const pending = new Set();
    window.addEventListener('pagehide', () => {
        for (const port of pending) port.close();
        pending.clear();
    });
    window.addEventListener('message', event => {
        if (event.source !== window || event.origin !== location.origin || event.ports.length !== 1 ||
            event.data?.channel !== 'org.deviceproof.agent.v2') return;
        const port = event.ports[0];
        const {operation, challenge} = event.data;
        if (!['health', 'capabilities', 'prove', 'password'].includes(operation) || pending.size >= 4) {
            port.postMessage({error: 'invalid_request'});
            port.close();
            return;
        }
        pending.add(port);
        port.postMessage({accepted: true});
        const finish = response => {
            if (!pending.delete(port)) return;
            port.postMessage(response);
            port.close();
        };
        // Never forward page-specified origins, credentials, URLs or arbitrary operations.
        const request = {operation};
        if (operation === 'password') {
            if (location.protocol !== 'http:' || document.visibilityState !== 'visible') return finish({error: 'origin_denied'});
            const {nonce, userCode, busiCenterCode} = event.data;
            if (![nonce, userCode, busiCenterCode].every(value => typeof value === 'string' && value.length <= 256)) {
                return finish({error: 'invalid_request'});
            }
            Object.assign(request, {nonce, userCode, busiCenterCode, reset: event.data.reset === true});
        }
        if (operation === 'prove') {
            if (!challenge?.claims || challenge.claims.origin !== location.origin ||
                typeof challenge.serverSignature !== 'string') return finish({error: 'proof_rejected'});
            const claims = {};
            for (const name of ['protocolVersion', 'challengeId', 'transactionId', 'accountBindingHash',
                'proofKeyHash', 'accountDisplay', 'loginMode', 'action', 'nonce', 'origin', 'issuedAt', 'expiresAt']) {
                const field = challenge.claims[name];
                if (typeof field !== 'string' && !Number.isSafeInteger(field)) return finish({error: 'proof_rejected'});
                claims[name] = field;
            }
            request.challenge = {claims, serverSignature: challenge.serverSignature};
            if (JSON.stringify(request).length > 4096) return finish({error: 'proof_rejected'});
        }
        try {
            chrome.runtime.sendMessage(request).then(finish, () => finish({error: 'disconnected'}));
        } catch (_) {
            finish({error: 'extension_missing'});
        }
    });
})();
