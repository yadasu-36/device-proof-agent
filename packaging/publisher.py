"""One release identity for installer signatures and the offline NCC download index."""
import argparse
import base64
import ctypes
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import tempfile


CERTIFICATE = Path(__file__).with_name("publisher.pem")
SERVICE = b"org.deviceproof.agent.publisher.v1"
ACCOUNT = b"release"
DOMAIN = b"DeviceProofAgent/download/v1\0"
PROJECT_ROOT = Path(__file__).resolve().parents[1]
VERSION_PATTERN = r"(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)"


def keychain(new_record=None):
    """Read or create one private item in the signing user's default macOS Keychain."""
    if sys.platform != "darwin":
        raise RuntimeError("This signing host requires the publisher's macOS Keychain")
    security = ctypes.CDLL("/System/Library/Frameworks/Security.framework/Security")
    identity = (None, len(SERVICE), SERVICE, len(ACCOUNT), ACCOUNT)
    if new_record is not None:
        status = security.SecKeychainAddGenericPassword(
            *identity, len(new_record), new_record, None)
        if status:
            raise RuntimeError(f"Cannot create publisher in Keychain ({status}). Existing items are never replaced.")
        return
    size = ctypes.c_uint32()
    data = ctypes.c_void_p()
    status = security.SecKeychainFindGenericPassword(
        *identity, ctypes.byref(size), ctypes.byref(data), None)
    if status:
        raise RuntimeError(f"Publisher unavailable in Keychain ({status}). Restore the existing signing identity.")
    try:
        return ctypes.string_at(data, size.value)
    finally:
        security.SecKeychainItemFreeContent(None, data)


def openssl(*arguments, data=None):
    result = subprocess.run(["openssl", *arguments], input=data, capture_output=True)
    if result.returncode:
        raise RuntimeError(f"Publisher operation failed: openssl {arguments[0]}")
    return result.stdout


def initialize():
    if CERTIFICATE.exists():
        raise RuntimeError("Publisher certificate already pinned. Refusing to replace it.")
    with tempfile.TemporaryDirectory(prefix="dpa-publisher-") as temp:
        password = secrets.token_urlsafe(40).encode("ascii") + b"\n"
        key = Path(temp) / "publisher.enc"
        encrypted = openssl("genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:3072",
                            "-aes-256-cbc", "-pass", "stdin", data=password)
        key.write_bytes(encrypted)
        certificate = openssl(
            "req", "-new", "-x509", "-sha256", "-key", key, "-days", "1825", "-passin", "stdin",
            "-subj", "/CN=Device Proof Agent Local Publisher",
            "-addext", "basicConstraints=critical,CA:FALSE",
            "-addext", "keyUsage=critical,digitalSignature",
            "-addext", "extendedKeyUsage=codeSigning", data=password)
        # Reserve the public path before creating the Keychain item. Never replace an existing identity.
        with CERTIFICATE.open("xb") as output:
            try:
                keychain(password + encrypted)
            except Exception:
                CERTIFICATE.unlink()
                raise
            output.write(certificate)


def public_key():
    return openssl("x509", "-in", CERTIFICATE, "-noout", "-pubkey")


def open_publisher(directory):
    password, encrypted = keychain().split(b"\n", 1)
    key = directory / "publisher.enc"
    key.write_bytes(encrypted)
    key.chmod(0o600)
    if openssl("pkey", "-in", key, "-passin", "stdin", "-pubout", data=password + b"\n") != public_key():
        raise RuntimeError("The Keychain signing identity does not match the pinned certificate")
    openssl("x509", "-in", CERTIFICATE, "-checkend", "0", "-noout")
    (directory / "publisher.pem").write_bytes(CERTIFICATE.read_bytes())
    return password.decode("ascii")


def project_version():
    cargo_toml = (PROJECT_ROOT / "Cargo.toml").read_text(encoding="utf-8")
    match = re.search(r'^version = "([^"]+)"$', cargo_toml, re.MULTILINE)
    if not match or not re.fullmatch(VERSION_PATTERN, match.group(1), re.ASCII):
        raise ValueError("Expected a numeric version in Cargo.toml")
    return match.group(1)


def write_manifest(package, version=None):
    version = version or project_version()
    if not re.fullmatch(VERSION_PATTERN, version, re.ASCII):
        raise ValueError("Expected a numeric release version")
    match = re.fullmatch(r"DeviceProofAgent-(windows-latest\.exe|macos-latest\.pkg)", package.name)
    if not match or not package.is_file() or package.is_symlink():
        raise ValueError("Expected a latest Windows or macOS universal package")
    suffix = match.group(1)
    system = "windows" if suffix == "windows-latest.exe" else "macos"
    content = package.read_bytes()
    digest = hashlib.sha256(content).hexdigest()
    if not content or package.with_name(package.name + ".sha256").read_text().split() != [digest, package.name]:
        raise ValueError("The final package does not match its SHA-256 sidecar")
    metadata = {"system": system, "version": version, "file": package.name, "bytes": len(content), "sha256": digest}
    payload = json.dumps(metadata, separators=(",", ":")).encode("ascii")
    with tempfile.TemporaryDirectory(prefix="dpa-manifest-") as temp:
        directory = Path(temp)
        password = open_publisher(directory)
        message = directory / "message"
        message.write_bytes(DOMAIN + payload)
        signature = openssl("dgst", "-sha256", "-sign", directory / "publisher.enc",
                            "-passin", "stdin", message, data=(password + "\n").encode("ascii"))
        (directory / "public.pem").write_bytes(public_key())
        (directory / "signature").write_bytes(signature)
        openssl("dgst", "-sha256", "-verify", directory / "public.pem",
                "-signature", directory / "signature", message)
    envelope = {"payload": base64.b64encode(payload).decode("ascii"),
                "signature": base64.b64encode(signature).decode("ascii")}
    destination = package.parent / f"DeviceProofAgent-{system}.json"
    with tempfile.NamedTemporaryFile("w", dir=package.parent, delete=False, encoding="ascii") as stream:
        json.dump(envelope, stream, separators=(",", ":"))
        stream.write("\n")
    try:
        os.replace(stream.name, destination)
    finally:
        Path(stream.name).unlink(missing_ok=True)
    print(destination)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers(dest="action", required=True)
    commands.add_parser("initialize")
    commands.add_parser("public-key")
    manifest = commands.add_parser("manifest")
    manifest.add_argument("package", type=Path)
    manifest.add_argument("version", nargs="?")
    options = parser.parse_args()
    if options.action == "initialize":
        initialize()
    elif options.action == "public-key":
        print(public_key().decode("ascii"), end="")
    else:
        write_manifest(options.package, options.version)
