"""Verify Apple's signatures and notarization before accepting a new or reused PKG."""
import argparse
import base64
import hashlib
from pathlib import Path
import subprocess
import tempfile
from xml.etree import ElementTree

from assets import CERTIFICATES, TEAM_ID, check_apple_certificate


def output(*args):
    return subprocess.check_output(args, stderr=subprocess.STDOUT, text=True)


def verify(folder, version, collect):
    pkg = folder / "DeviceProofAgent-macos-latest.pkg"
    if pkg.is_symlink() or not pkg.is_file():
        raise ValueError("Expected a regular macOS installer")
    subprocess.run(["xcrun", "stapler", "validate", pkg], check=True)
    status = output("pkgutil", "--check-signature", pkg)
    if "Developer ID Installer:" not in status or "trusted timestamp" not in status:
        raise ValueError("Missing Developer ID Installer signature or trusted timestamp")
    if "source=Notarized Developer ID" not in output("spctl", "--assess", "--type", "install", "-vv", pkg):
        raise ValueError("Gatekeeper did not confirm Apple notarization")
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        toc = root / "toc.xml"
        subprocess.run(["xar", "-f", pkg, "--dump-toc=" + str(toc)], check=True)
        xml = ElementTree.parse(toc)
        installer = base64.b64decode(xml.findtext(".//signature//{*}X509Certificate") or "")
        cms = base64.b64decode(xml.findtext(".//x-signature//{*}X509Certificate") or "")
        if not installer or installer != cms:
            raise ValueError("PKG signature certificates do not match")
        base = root / "package"
        subprocess.run(["pkgutil", "--expand-full", pkg, base], check=True)
        info = ElementTree.parse(base / "PackageInfo").getroot()
        if info.get("version") != version or info.get("identifier") != "org.deviceproof.agent":
            raise ValueError("Unexpected macOS package version or identifier")
        agent = base / "Payload/Library/Application Support/Device Proof Agent/bin/device-proof-agent"
        helper = base / "Scripts/device-key-access"
        requirement = (
            f'anchor apple generic and certificate leaf[subject.OU] = "{TEAM_ID}" '
            'and certificate 1[field.1.2.840.113635.100.6.2.6] exists '
            'and certificate leaf[field.1.2.840.113635.100.6.1.13] exists'
        )
        leaves = []
        for name, binary in [("agent", agent), ("acl-helper", helper)]:
            if sorted(output("lipo", "-archs", binary).split()) != ["arm64", "x86_64"]:
                raise ValueError(f"Expected universal2 for {name}")
            required_identity = f'identifier "{binary.name}" and {requirement}'
            subprocess.run(["codesign", "--verify", "--strict", "--all-architectures", "-R=" + required_identity, binary], check=True)
            for arch in ("arm64", "x86_64"):
                prefix = str(root / (name + "-" + arch + "-cert-"))
                details = output("codesign", "-d", "--arch", arch, "--verbose=4", "--extract-certificates=" + prefix, binary)
                if "runtime" not in details or "Timestamp=" not in details:
                    raise ValueError(f"Missing hardened runtime or timestamp for {name} {arch}")
                leaves.append(Path(prefix + "0").read_bytes())
        application = leaves[0]
        if any(leaf != application for leaf in leaves):
            raise ValueError("Different Developer ID signers across executables or architectures")
        for name, data, role in [(CERTIFICATES[0], application, "Application"),
                                 (CERTIFICATES[1], installer, "Installer")]:
            check_apple_certificate(data, role)
            if collect:
                (folder / name).write_bytes(data)
            elif (folder / name).read_bytes() != data:
                raise ValueError(f"Unexpected published certificate {name}")
    if collect:
        digest = hashlib.sha256(pkg.read_bytes()).hexdigest()
        pkg.with_suffix(".pkg.sha256").write_text(f"{digest}  {pkg.name}\n", encoding="ascii")
    print("Company Developer ID, universal binary, Apple ticket and Gatekeeper verified")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("version")
    parser.add_argument("folder", type=Path)
    parser.add_argument("--collect", action="store_true")
    args = parser.parse_args()
    verify(args.folder, args.version, args.collect)
