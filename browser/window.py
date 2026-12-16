#!/usr/bin/env python3
"""Export site settings separately from the three public keys pinned in the agent."""
import argparse
import json
from pathlib import Path
from build import canonical, write


def build_window(deployment, output):
    window = deployment.get('window', deployment)
    dynamic = window.get('signedIntranet', False)
    if type(dynamic) is not bool or (dynamic and 'privateHttpPorts' in window):
        raise ValueError('Choose signedIntranet or a fixed privateHttpPorts list')
    origins = [canonical(origin) for origin in deployment.get('allowedOrigins', [])]
    if dynamic and any(origin.startswith('http://') for origin in origins):
        raise ValueError('Signed intranet mode takes no fixed HTTP origins')
    if (not origins and not dynamic) or len(set(origins)) != len(origins):
        raise ValueError('Register unique, exact origins')
    environment = deployment['environment']
    if not isinstance(environment, str) or not environment.strip():
        raise ValueError('Specify the deployment environment')
    # A previous window profile can also be exported without its public keys.
    paths = window['loginPaths']
    if not paths or not isinstance(paths, list) or len(set(paths)) != len(paths):
        raise ValueError('Register unique login page paths')
    profile = {
        'environment': environment,
        'allowedOrigins': origins,
        'window': {'loginPaths': paths},
    }
    if dynamic:
        profile['window']['signedIntranet'] = True
    if 'privateHttpPorts' in window:
        ports = window['privateHttpPorts']
        if (not isinstance(ports, list) or not ports or
                any(type(port) is not int or not 1 <= port <= 65535 for port in ports) or
                len(set(ports)) != len(ports)):
            raise ValueError('Private HTTP needs unique valid ports')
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
