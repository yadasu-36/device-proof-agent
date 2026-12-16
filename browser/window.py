#!/usr/bin/env python3
"""Build the public, extension-free system service profile for one NCC deployment."""
import argparse
import json
from pathlib import Path
from build import canonical, write


def build_window(deployment, output):
    origins = [canonical(origin) for origin in deployment['allowedOrigins']]
    if not origins and not deployment.get('privateHttpPorts'):
        raise ValueError('Register fixed origins or private HTTP ports')
    if len(set(origins)) != len(origins):
        raise ValueError('Register unique, exact origins')
    paths = deployment['loginPaths']
    if not paths or not isinstance(paths, list) or len(set(paths)) != len(paths):
        raise ValueError('Register unique login page paths')
    profile = {key: deployment[key] for key in ('environment', 'challengePublicKey', 'proofEncryptionPublicKey')}
    profile['allowedOrigins'] = origins
    profile['window'] = {'loginPaths': paths, 'loginPublicKey': deployment.get('loginPublicKey')}
    if 'privateHttpPorts' in deployment:
        ports = deployment['privateHttpPorts']
        if (not isinstance(ports, list) or not ports or
                any(type(port) is not int or not 1 <= port <= 65535 for port in ports) or
                len(set(ports)) != len(ports) or not deployment.get('loginPublicKey')):
            raise ValueError('Private HTTP needs unique valid ports and the paired login public key')
        profile['window']['privateHttpPorts'] = sorted(ports)
    if output.exists():
        raise FileExistsError(output)
    output.parent.mkdir(parents=True, exist_ok=True)
    write(output, profile)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('deployment', type=Path)
    parser.add_argument('output', type=Path)
    args = parser.parse_args()
    build_window(json.loads(args.deployment.read_text(encoding='utf-8')), args.output)
