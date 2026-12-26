"""Validate the exact public installer set and both NCC manifests before publication."""
import argparse
import base64
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[2]
TEAM_ID = "R9H33JX4W4"
PUBLISHER = ROOT / "packaging/publisher.pem"
DOMAIN = b"DeviceProofAgent/download/v1\0"
SUFFIXES = {"macos": "macos-latest.pkg", "windows": "windows-latest.exe"}
CERTIFICATES = ["DeviceProofAgent-macOS-Publisher.cer", "DeviceProofAgent-macos-Installer.cer",
                "DeviceProofAgent-windows-Installer.cer"]


def names(version):
    if not re.fullmatch(r"(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)", version, re.ASCII):
        raise ValueError("Expected a numeric release version")
    files = set(CERTIFICATES)
    for system, suffix in SUFFIXES.items():
        package = f"DeviceProofAgent-{suffix}"
        files.update([package, package + ".sha256", f"DeviceProofAgent-{system}.json"])
    return files


def check_package(folder, name):
    package = folder / name
    digest = hashlib.sha256(package.read_bytes()).hexdigest()
    if not package.stat().st_size or (folder / (name + ".sha256")).read_bytes() != f"{digest}  {name}\n".encode():
        raise ValueError(f"Bad checksum for {name}")
    return digest


def check_apple_certificate(data, role):
    marker = {"Application": "1.2.840.113635.100.6.1.13", "Installer": "1.2.840.113635.100.6.1.14"}[role]
    details = subprocess.check_output(
        ["openssl", "x509", "-inform", "DER", "-noout", "-nameopt", "RFC2253", "-subject", "-text"],
        input=data,
    ).decode("utf-8", errors="replace")
    subject = next(line for line in details.splitlines() if line.startswith("subject="))
    if (f"CN=Developer ID {role}: " not in subject or not re.search(rf"\bOU={TEAM_ID}(?:,|$)", subject)
            or marker + ":" not in details):
        raise ValueError(f"Expected company's Developer ID {role} certificate")


def verify(folder, version):
    expected = names(version)
    if folder.is_symlink() or {file.name for file in folder.iterdir()} != expected:
        raise ValueError("Expected exactly the nine public release files")
    for name in expected:
        path = folder / name
        if path.is_symlink() or not path.is_file():
            raise ValueError(f"Invalid release file {name}")

    der = subprocess.check_output(["openssl", "x509", "-in", PUBLISHER, "-outform", "DER"])
    if (folder / CERTIFICATES[2]).read_bytes() != der:
        raise ValueError("Windows installer certificate differs from the pinned publisher")
    check_apple_certificate((folder / CERTIFICATES[0]).read_bytes(), "Application")
    check_apple_certificate((folder / CERTIFICATES[1]).read_bytes(), "Installer")
    with tempfile.TemporaryDirectory() as tmp:
        public = Path(tmp, "public.pem")
        public.write_bytes(subprocess.check_output(["openssl", "x509", "-in", PUBLISHER, "-pubkey", "-noout"]))
        for system, suffix in SUFFIXES.items():
            package = folder / f"DeviceProofAgent-{suffix}"
            digest = check_package(folder, package.name)
            envelope = json.loads((folder / f"DeviceProofAgent-{system}.json").read_bytes())
            if set(envelope) != {"payload", "signature"}:
                raise ValueError("Unexpected fields in the download manifest")
            payload = base64.b64decode(envelope["payload"], validate=True)
            metadata = {"system": system, "version": version, "file": package.name,
                        "bytes": package.stat().st_size, "sha256": digest}
            if payload != json.dumps(metadata, separators=(",", ":")).encode("ascii"):
                raise ValueError(f"Manifest does not identify {package.name}")
            signature = Path(tmp, "signature")
            signature.write_bytes(base64.b64decode(envelope["signature"], validate=True))
            subprocess.run(["openssl", "dgst", "-sha256", "-verify", public, "-signature", signature],
                           input=DOMAIN + payload, check=True)
            print(f"{digest}  {package.name}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("version")
    parser.add_argument("folder", type=Path)
    parser.add_argument("--collect", type=Path, help="Collect public files from a fresh build directory")
    args = parser.parse_args()
    if args.collect:
        args.folder.mkdir()
        for entry in names(args.version):
            source = args.collect / entry
            if source.is_symlink() or not source.is_file():
                raise SystemExit(f"Missing build output {entry}")
            shutil.copyfile(source, args.folder / entry)
    verify(args.folder, args.version)
