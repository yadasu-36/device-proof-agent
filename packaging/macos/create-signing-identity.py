#!/usr/bin/env python3
import argparse
import hashlib
import os
from pathlib import Path
import secrets
import subprocess
import tempfile


def execute(arguments, payload=None, environment=None):
    result = subprocess.run(arguments, input=payload, env=environment, capture_output=True)
    if result.returncode:
        raise RuntimeError("Signing identity operation failed. Check the Keychain and OpenSSL permissions.")
    return result.stdout


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--certificate", type=Path, required=True)
    options = parser.parse_args()
    subject = "Device Proof Agent Self-Signed"
    keychain = Path.home() / "Library/Keychains/login.keychain-db"
    existing = subprocess.run(["security", "find-certificate", "-c", subject, "-p", str(keychain)], capture_output=True)
    if existing.returncode == 0:
        certificate = existing.stdout
    else:
        private_key = execute(["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:3072"])
        certificate = execute([
            "openssl", "req", "-new", "-x509", "-sha256", "-key", "/dev/stdin",
            "-subj", "/CN=" + subject, "-days", "1825",
            "-addext", "basicConstraints=critical,CA:FALSE",
            "-addext", "keyUsage=critical,digitalSignature",
            "-addext", "extendedKeyUsage=codeSigning",
        ], private_key)
        password = secrets.token_urlsafe(48)
        environment = dict(os.environ, DPA_P12_PASSWORD=password)
        with tempfile.TemporaryDirectory(prefix="dpa-signing-") as directory:
            certificate_path = Path(directory) / "publisher.pem"
            certificate_path.write_bytes(certificate)
            archive = execute([
                "openssl", "pkcs12", "-export", "-name", subject,
                "-in", str(certificate_path), "-inkey", "/dev/stdin", "-passout", "env:DPA_P12_PASSWORD",
                "-keypbe", "PBE-SHA1-3DES", "-certpbe", "PBE-SHA1-3DES", "-macalg", "sha1",
            ], private_key, environment)
            archive_path = Path(directory) / "identity.p12"
            archive_path.write_bytes(archive)
            archive_path.chmod(0o600)
            if any(char in str(archive_path) + str(keychain) for char in ['"', '\n', '\\']):
                raise RuntimeError("Invalid Keychain path")
            command = (f'import "{archive_path}" -k "{keychain}" -x -P {password} '
                       '-T /usr/bin/codesign -T /usr/bin/productsign\n')
            execute(["/usr/bin/security", "-i"], command.encode())
            imported = execute(["security", "find-certificate", "-c", subject, "-p", str(keychain)])
            if imported.strip() != certificate.strip():
                raise RuntimeError("Could not confirm the imported signing identity")
        del private_key, archive, password, environment
    der = execute(["openssl", "x509", "-outform", "DER"], certificate)
    options.certificate.parent.mkdir(parents=True, exist_ok=True)
    options.certificate.write_bytes(der)
    print(hashlib.sha1(der).hexdigest().upper())


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, OSError):
        raise SystemExit("Could not prepare the self-signed identity. Private material was kept out of command output.")
