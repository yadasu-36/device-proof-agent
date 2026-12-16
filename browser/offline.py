#!/usr/bin/env python3
"""Build an offline CRX3 and matching Chrome/Edge policy fragments for managed devices."""
import argparse
import json
from pathlib import Path, PurePosixPath, PureWindowsPath
import subprocess
import tempfile
from xml.etree import ElementTree

from build import HERE, VERSION, build, write


def feed(bundle, platform, directory, extension_id):
    base = directory.as_uri()
    root = ElementTree.Element('gupdate', xmlns='http://www.google.com/update2/response', protocol='2.0')
    app = ElementTree.SubElement(root, 'app', appid=extension_id)
    ElementTree.SubElement(app, 'updatecheck', codebase=base + '/extension.crx', version=VERSION)
    ElementTree.ElementTree(root).write(bundle / (platform + '-updates.xml'),
                                        xml_declaration=True, encoding='utf-8')
    policy = {'installation_mode': 'normal_installed', 'update_url': base + '/updates.xml',
              'override_update_url': True}
    write(bundle / (platform + '-policy.json'), {'ExtensionSettings': {extension_id: policy}})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('deployment', type=Path)
    parser.add_argument('keystore', type=Path, help='JCEKS with alias extension. Supply passphrase by console or pipe.')
    parser.add_argument('output', type=Path)
    parser.add_argument('--windows-program-files', type=PureWindowsPath, default=r'C:\Program Files')
    args = parser.parse_args()
    config = json.loads(args.deployment.read_text(encoding='utf-8'))
    if config.get('storeIds') or config.get('managedUpdates'):
        parser.error('Offline delivery cannot be combined with another extension source')
    if not config.get('manifestKey') or len(config.get('extensionIds', [])) != 1:
        parser.error('Provide the extension public key and its single registered ID')
    if not args.windows_program_files.is_absolute() or len(args.windows_program_files.drive) != 2:
        parser.error('Specify an absolute local Windows Program Files directory')
    if args.output.exists():
        parser.error('Choose a new output directory')
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=args.output.parent) as tmp:
        bundle = Path(tmp) / 'browser'
        profile = build(config, bundle)
        subprocess.run(['javac', '-encoding', 'UTF-8', '-d', tmp, HERE / 'SignExtension.java'],
                       check=True, stdin=subprocess.DEVNULL)
        subprocess.run(['java', '-Djava.awt.headless=true', '-cp', tmp, 'SignExtension',
                        args.keystore, bundle, config['manifestKey']], check=True)
        extension_id = profile['extensionIds'][0]
        feed(bundle, 'macos', PurePosixPath('/Library/Application Support/Device Proof Agent/Browser'), extension_id)
        feed(bundle, 'windows', args.windows_program_files / 'Device Proof Agent' / 'Browser', extension_id)
        bundle.rename(args.output)
    print('Offline extension signed for', profile['environment'], extension_id, VERSION)


if __name__ == '__main__':
    main()
