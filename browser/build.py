#!/usr/bin/env python3
"""Build the browser extension and host manifests from public deployment data."""
import argparse
import base64
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import shutil
from urllib.parse import urlsplit
import zipfile

HERE = Path(__file__).resolve().parent
HOST = 'org.deviceproof.agent'
PATHS = ['/uap/rbac/login/main/index.html']
STORES = {'chrome': 'https://clients2.google.com/service/update2/crx',
          'edge': 'https://edge.microsoft.com/extensionwebstorebase/v1/crx'}
MAC_BINARY = '/Library/Application Support/Device Proof Agent/bin/device-proof-agent'
VERSION = re.search(r'^version = "([0-9.]+)"', (HERE.parent/'Cargo.toml').read_text(), re.M).group(1)
PRIVATE = [ipaddress.ip_network(cidr) for cidr in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16')]


def canonical(value):
    url = urlsplit(value)
    host = url.hostname or ''
    if url.scheme not in ('http', 'https') or not host or url.port == 0 or len(value) > 512:
        raise ValueError('Invalid site')
    if url.scheme == 'http' or re.fullmatch(r'[.0-9]+', host):
        address = ipaddress.IPv4Address(host)
        if url.scheme == 'http' and not any(address in network for network in PRIVATE):
            raise ValueError('Only named RFC 1918 IPv4 addresses can use HTTP')
    elif len(host) > 253 or not all(re.fullmatch('[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?', label) for label in host.split('.')):
        raise ValueError('Invalid DNS name')
    base = url.scheme + '://' + host
    if value != base + (':' + str(url.port) if url.port else ''):
        raise ValueError('Use an exact lowercase origin without a path')
    return base if url.port == (80 if url.scheme == 'http' else 443) else value


def write(path, obj):
    path.write_text(json.dumps(obj, separators=(',', ':')), encoding='utf-8')


def build(config, out):
    keys = ['environment', 'allowedOrigins', 'extensionIds', 'challengePublicKey', 'proofEncryptionPublicKey']
    if set(config) - set(keys + ['manifestKey', 'loginPublicKey', 'storeIds', 'loginPaths', 'managedUpdates']):
        raise ValueError('Unrecognized deployment property')
    profile = {k: config[k] for k in keys}
    origins = [canonical(value) for value in profile['allowedOrigins']]
    ids = profile['extensionIds']
    if not origins or len(origins) != len(set(origins)) or not ids or len(ids) != len(set(ids)):
        raise ValueError('Sites and extension IDs must be nonempty and unique')
    if not all(re.fullmatch('[a-p]{32}', uid) for uid in ids):
        raise ValueError('Invalid extension ID')
    profile['allowedOrigins'] = origins
    public_key = config.get('loginPublicKey')
    if any(origin.startswith('http://') for origin in origins) and not re.fullmatch('[a-zA-Z0-9_-]{390,1024}', public_key or ''):
        raise ValueError('The HTTP login RSA public key (SPKI, Base64URL) is required')
    stores = config.get('storeIds', {})
    if not all(name in STORES and uid in ids for name, uid in stores.items()):
        raise ValueError('Store IDs must be registered Native Messaging clients')
    # Intranet distribution is an IT policy input, never a consumer store request.
    managed = config.get('managedUpdates', {})
    if not isinstance(managed, dict) or set(managed) & set(stores):
        raise ValueError('Choose one distribution channel for each browser')
    for browser, entry in managed.items():
        if browser not in STORES or not isinstance(entry, dict) or entry.get('id') not in ids:
            raise ValueError('Managed extension IDs must be registered Native Messaging clients')
        update = urlsplit(entry.get('updateUrl', ''))
        canonical(update.scheme + '://' + update.netloc)
        if update.query or update.fragment or not re.fullmatch(r'/[A-Za-z0-9_./-]+', update.path) or '..' in update.path:
            raise ValueError('Use a fixed update manifest URL without credentials or query parameters')
    paths = config.get('loginPaths', PATHS)
    if not isinstance(paths, list) or not paths or any(
            not re.fullmatch(r'/[A-Za-z0-9_./-]+', path) or '..' in path or '//' in path for path in paths):
        raise ValueError('Provide exact login page paths')
    sites = sorted({urlsplit(origin).scheme + '://' + urlsplit(origin).hostname for origin in origins})
    matches = [site + path + '*' for site in sites for path in paths]
    manifest = {'manifest_version': 3, 'name': 'Device Proof Agent', 'version': VERSION,
                'description': '连接已登记的登录页面与本机设备验证服务。',
                'minimum_chrome_version': '106', 'permissions': ['nativeMessaging'],
                'background': {'service_worker': 'worker.js'},
                'content_security_policy': {'extension_pages': "default-src 'self'; connect-src 'none'; object-src 'none'; form-action 'none'; frame-ancestors 'none'"},
                'content_scripts': [{'matches': matches, 'js': ['content.js'], 'run_at': 'document_start', 'all_frames': False}]}
    if config.get('manifestKey'):
        digest = hashlib.sha256(base64.b64decode(config['manifestKey'], validate=True)).hexdigest()[:32]
        uid = ''.join(chr(97 + int(ch, 16)) for ch in digest)
        if uid not in ids:
            raise ValueError('The development manifest key does not match any allowed extension ID')
        manifest['key'] = config['manifestKey']
    out.mkdir(parents=True, exist_ok=True)
    extension = out/'extension'
    extension.mkdir(exist_ok=True)
    write(out/'native.json', profile)
    write(extension/'manifest.json', manifest)
    policy = {'origins': origins, 'paths': paths, 'loginPublicKey': public_key}
    (extension/'sites.js').write_text('const sites = ' + json.dumps(policy) + ';\n', encoding='utf-8')
    sources = ['content.js', 'worker.js', 'credential.html', 'credential.css', 'credential.js']
    with zipfile.ZipFile(out/'extension.zip', 'w', zipfile.ZIP_DEFLATED) as archive:
        for name in sources:
            shutil.copyfile(HERE/name, extension/name)
        for name in sources + ['manifest.json', 'sites.js']:
            archive.write(extension/name, name)
    for os_name, path in [('macos', MAC_BINARY), ('windows', 'device-proof-agent.exe')]:
        write(out/(os_name + '.json'), {'name': HOST, 'description': 'Device Proof Agent',
              'path': path, 'type': 'stdio', 'allowed_origins': ['chrome-extension://' + uid + '/' for uid in ids]})
    # Only published IDs may request external installation. Enterprise policy is
    # exported separately for the administrator and is never applied by the package.
    defines = []
    for browser in STORES:
        for suffix in ('.id', '-external.json', '-policy.json'):
            (out/(browser + suffix)).unlink(missing_ok=True)
    for browser, uid in stores.items():
        (out/(browser + '.id')).write_text(uid, encoding='ascii')
        defines.append('!define ' + browser.upper() + '_STORE_ID "' + uid + '"')
        write(out/(browser + '-external.json'), {'external_update_url': STORES[browser]})
    updates = {browser: {'id': uid, 'updateUrl': STORES[browser]} for browser, uid in stores.items()}
    updates.update(managed)
    for browser, entry in updates.items():
        write(out/(browser + '-policy.json'), {'ExtensionSettings': {
            entry['id']: {'installation_mode': 'normal_installed', 'update_url': entry['updateUrl']}}})
    (out/'stores.nsh').write_text('\n'.join(defines) + '\n', encoding='ascii')
    write(out/'stores.json', stores)
    return profile


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('config', type=Path)
    parser.add_argument('out', type=Path)
    args = parser.parse_args()
    build(json.loads(args.config.read_text(encoding='utf-8')), args.out)
