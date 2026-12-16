const input = document.getElementById('password');
const submit = document.getElementById('submit');
const output = document.getElementById('error');
const encoder = new TextEncoder();

function encode(bytes) {
    return btoa(String.fromCharCode(...bytes)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

// Compact JWE (RFC 7516). The key is supplied by the installed component, never by NCC page scripts.
async function seal(key, context, password) {
    const header = encode(encoder.encode(JSON.stringify({alg: 'RSA-OAEP-256', enc: 'A256GCM'})));
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const aes = await crypto.subtle.generateKey({name: 'AES-GCM', length: 256}, true, ['encrypt']);
    const wrapped = await crypto.subtle.wrapKey('raw', aes, key, {name: 'RSA-OAEP'});
    const clear = encoder.encode(JSON.stringify({...context, password}));
    try {
        const data = new Uint8Array(await crypto.subtle.encrypt({
            name: 'AES-GCM', iv, additionalData: encoder.encode(header), tagLength: 128
        }, aes, clear));
        return [header, encode(new Uint8Array(wrapped)), encode(iv), encode(data.slice(0, -16)), encode(data.slice(-16))].join('.');
    } finally {
        clear.fill(0);
    }
}

async function passwordForm(context, publicKey, complete) {
    const der = Uint8Array.from(atob(publicKey.replace(/-/g, '+').replace(/_/g, '/')), ch => ch.charCodeAt(0));
    const key = await crypto.subtle.importKey('spki', der, {name: 'RSA-OAEP', hash: 'SHA-256'}, false, ['wrapKey']);
    if (key.algorithm.modulusLength < 2048) throw new Error('invalid key');
    document.getElementById('origin').textContent = context.origin;
    document.getElementById('center').textContent = context.busiCenterCode;
    document.getElementById('account').textContent = context.userCode;
    const confirmation = document.getElementById('confirm');
    if (context.reset) {
        document.querySelector('.dialog-desc').textContent = '密码已过期，请设置新密码后重新登录。';
        document.querySelector('label[for="password"]').textContent = '新密码';
        input.placeholder = '请输入新密码';
        document.getElementById('confirmation').hidden = false;
        confirmation.disabled = false;
        submit.textContent = '修改密码';
    }
    const form = document.getElementById('login');
    form.hidden = submit.hidden = false;
    output.textContent = '';
    form.onsubmit = async event => {
        event.preventDefault();
        if (submit.disabled || !input.value) return;
        if (context.reset && confirmation.value !== input.value) {
            output.textContent = '两次输入的新密码不一致。';
            confirmation.focus();
            return;
        }
        submit.disabled = true;
        try {
            const envelope = await seal(key, context, input.value);
            input.value = '';
            if (context.reset) confirmation.value = '';
            await complete(envelope);
        } catch (_) {
            input.value = '';
            if (context.reset) confirmation.value = '';
            output.textContent = '验证已中断，请返回登录页重试。';
        }
    };
    input.disabled = submit.disabled = false;
    input.focus();
}

async function initialize() {
    const {context, publicKey} = await chrome.runtime.sendMessage({action: 'context'});
    if (!context) return window.close();
    await passwordForm(context, publicKey, envelope => chrome.runtime.sendMessage({action: 'complete', envelope}));
    // Keep the request alive while a user reads the dialog. No credentials are persisted.
    setInterval(async () => {
        const result = await chrome.runtime.sendMessage({action: 'context'});
        if (result.context?.nonce !== context.nonce) window.close();
    }, 20000);
}

document.getElementById('cancel').onclick = () => window.close();
if (location.protocol === 'chrome-extension:') {
    initialize().catch(() => { output.textContent = '无法读取登录配置，请联系管理员。'; });
}
