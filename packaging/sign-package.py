import argparse
import hashlib
import json
import os
from pathlib import Path
import secrets
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[1]
DIST = ROOT / "dist"


def run(arguments, **options):
    return subprocess.run(arguments, check=True, **options)


def self_signed_certificate(directory, platform):
    password = secrets.token_urlsafe(40)
    environment = dict(os.environ, DPA_BUILD_PASSWORD=password)
    key = directory / "publisher.enc"
    certificate = directory / "publisher.pem"
    run(["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:3072",
         "-aes-256-cbc", "-pass", "env:DPA_BUILD_PASSWORD", "-out", key],
        env=environment, stderr=subprocess.PIPE)
    run(["openssl", "req", "-new", "-x509", "-sha256", "-key", key, "-days", "365",
         "-passin", "env:DPA_BUILD_PASSWORD", "-out", certificate,
         "-subj", f"/CN=Device Proof Agent {platform} Test Publisher",
         "-addext", "basicConstraints=critical,CA:FALSE", "-addext", "keyUsage=critical,digitalSignature",
         "-addext", "extendedKeyUsage=codeSigning"], env=environment)
    return environment


def sign_windows_file(path, directory, environment):
    signed = directory / "signed.exe"
    certificate = directory / "publisher.pem"
    run(["osslsigncode", "sign", "-certs", certificate, "-key", directory / "publisher.enc",
         "-readpass", "-", "-h", "sha256", "-in", path, "-out", signed],
        input=(environment["DPA_BUILD_PASSWORD"] + "\n").encode())
    run(["osslsigncode", "verify", "-CAfile", certificate, "-in", signed], stdout=subprocess.PIPE)
    signed.replace(path)


def build_windows(directory, environment):
    metadata = json.loads(run(["cargo", "metadata", "--locked", "--no-deps", "--format-version", "1"],
                              cwd=ROOT, stdout=subprocess.PIPE).stdout)
    version = metadata["packages"][0]["version"]
    target = "x86_64-pc-windows-gnu"
    build = ["cargo", "build", "--release", "--locked", "--target", target]
    libraries = run(["rustc", "--print", "target-libdir", "--target", target], stdout=subprocess.PIPE, text=True).stdout.strip()
    build_environment = dict(os.environ, CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER="x86_64-w64-mingw32-gcc")
    if not list(Path(libraries).glob("libstd-*.rlib")):
        build.extend(["-Z", "build-std=std,panic_abort"])
        build_environment["RUSTC_BOOTSTRAP"] = "1"
    run(build, cwd=ROOT, env=build_environment)
    binary = directory / "device-proof-agent.exe"
    binary.write_bytes((Path(metadata["target_directory"]) / target / "release" / binary.name).read_bytes())
    sign_windows_file(binary, directory, environment)
    installer = directory / f"DeviceProofAgent-{version}-windows-x64.exe"
    configuration = Path(os.environ.get("DPA_PACKAGE_CONFIG", ROOT / "packaging/config.example.json")).resolve(strict=True)
    run(["makensis", "-V2", f"-DAPP_VERSION={version}", f"-DAGENT_BINARY={binary}",
         f"-DCONFIG_FILE={configuration}", f"-DOUTPUT_FILE={installer}",
         f"-DCROSS_SIGNER={Path(__file__).resolve()}", ROOT / "packaging/windows/installer.nsi"],
        env=dict(environment, DPA_SIGNING_DIRECTORY=str(directory)), cwd=ROOT)
    sign_windows_file(installer, directory, environment)
    output = DIST / installer.name
    installer.replace(output)
    digest = hashlib.sha256(output.read_bytes()).hexdigest()
    output.with_suffix(".exe.sha256").write_text(f"{digest}  {output.name}\n", encoding="ascii")
    print(output)


def main():
    parser = argparse.ArgumentParser(description="Create self-signed local test packages")
    commands = parser.add_subparsers(dest="platform", required=True)
    mac = commands.add_parser("macos")
    mac.add_argument("source", type=Path)
    mac.add_argument("output", type=Path)
    commands.add_parser("windows")
    commands.add_parser("uninstaller").add_argument("source", type=Path)
    options = parser.parse_args()
    if options.platform == "uninstaller":
        sign_windows_file(options.source, Path(os.environ["DPA_SIGNING_DIRECTORY"]), os.environ)
        return
    DIST.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="dpa-sign-") as staging:
        directory = Path(staging)
        environment = self_signed_certificate(directory, options.platform)
        certificate = directory / "publisher.pem"
        if options.platform == "macos":
            tool = os.environ.get("DPA_RCODESIGN", ROOT / "target/signing-tools/bin/rcodesign")
            private_key = run(["openssl", "pkey", "-in", directory / "publisher.enc", "-passin", "env:DPA_BUILD_PASSWORD"],
                              env=environment, stdout=subprocess.PIPE).stdout
            run([tool, "sign", "--pem-file", "/dev/stdin", "--timestamp-url", "none", options.source, directory / "signed.pkg"],
                input=private_key + certificate.read_bytes())
            (directory / "signed.pkg").replace(options.output)
        else:
            build_windows(directory, environment)
        run(["openssl", "x509", "-in", certificate, "-outform", "DER", "-out",
             DIST / f"DeviceProofAgent-{options.platform}-Installer.cer"])


if __name__ == "__main__":
    main()
