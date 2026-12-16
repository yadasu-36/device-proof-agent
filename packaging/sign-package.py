import argparse
import hashlib
import json
import os
from pathlib import Path
import secrets
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[1]
DIST = Path(os.environ.get("DPA_OUTPUT_DIR") or ROOT / "dist").resolve()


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


def cargo_metadata():
    return json.loads(run(["cargo", "metadata", "--locked", "--no-deps", "--format-version", "1"],
                          cwd=ROOT, stdout=subprocess.PIPE).stdout)


def publish_windows_file(installer, directory, environment):
    sign_windows_file(installer, directory, environment)
    output = DIST / installer.name
    installer.replace(output)
    digest = hashlib.sha256(output.read_bytes()).hexdigest()
    output.with_suffix(".exe.sha256").write_text(f"{digest}  {output.name}\n", encoding="ascii")
    print(output)


def bundle_windows(source, directory, environment):
    version = cargo_metadata()["packages"][0]["version"]
    source = source.resolve(strict=True)
    certificate = source / "DeviceProofAgent-windows-Installer.cer"
    trusted = directory / "payload.pem"
    run(["openssl", "x509", "-inform", "DER", "-in", certificate, "-out", trusted])
    inputs = []
    for arch in ("x64", "x86"):
        name = f"DeviceProofAgent-{version}-windows-{arch}.exe"
        installer = directory / name
        installer.write_bytes((source / name).read_bytes())
        digest = hashlib.sha256(installer.read_bytes()).hexdigest()
        expected = (source / f"{name}.sha256").read_text(encoding="ascii").strip()
        if expected != f"{digest}  {name}":
            raise ValueError(f"Checksum mismatch for {name}")
        run(["osslsigncode", "verify", "-CAfile", trusted, "-in", installer], stdout=subprocess.PIPE)
        inputs.append(f"-D{arch.upper()}_INSTALLER={installer}")

    bundle = directory / f"DeviceProofAgent-{version}-windows.exe"
    run(["makensis", "-V2", f"-DAPP_VERSION={version}", *inputs, f"-DOUTPUT_FILE={bundle}",
         ROOT / "packaging/windows/universal.nsi"], cwd=ROOT)
    publish_windows_file(bundle, directory, environment)
    if source != DIST:
        (DIST / certificate.name).write_bytes(certificate.read_bytes())


def build_windows(directory, environment, architecture):
    metadata = cargo_metadata()
    version = metadata["packages"][0]["version"]
    cpu = {"x64": "x86_64", "x86": "i686"}[architecture]
    target = f"{cpu}-win7-windows-gnu"
    build = ["cargo", "build", "--release", "--locked", "--target", target]
    libraries = run(["rustc", "--print", "target-libdir", "--target", target], stdout=subprocess.PIPE, text=True).stdout.strip()
    configuration = Path(os.environ["DPA_PACKAGE_CONFIG"]).resolve(strict=True)
    profile = json.loads(configuration.read_bytes())
    native = "extensionIds" in profile or "window" in profile
    build_environment = os.environ.copy()
    build_environment.pop("DPA_NATIVE_PROFILE", None)
    build_environment.pop("DPA_SYSTEM_SERVICE", None)
    if native:
        build_environment["DPA_NATIVE_PROFILE"] = json.dumps(profile, separators=(",", ":"))
        build_environment["DPA_SYSTEM_SERVICE"] = "1"
    validation = ["cargo", "run", "--locked", "--release", "--quiet", "--", "--config", configuration, "--check-config"]
    run(validation, cwd=ROOT, env=build_environment)
    target_key = target.replace("-", "_")
    compiler = f"{cpu}-w64-mingw32-gcc"
    build_environment[f"CARGO_TARGET_{target_key.upper()}_LINKER"] = compiler
    build_environment[f"CC_{target_key}"] = compiler
    build_environment[f"AR_{target_key}"] = f"{cpu}-w64-mingw32-ar"
    if not list(Path(libraries).glob("libstd-*.rlib")):
        build.extend(["-Z", "build-std=std,panic_abort"])
        build_environment["RUSTC_BOOTSTRAP"] = "1"
    run(build, cwd=ROOT, env=build_environment)
    binary = directory / "device-proof-agent.exe"
    binary.write_bytes((Path(metadata["target_directory"]) / target / "release" / binary.name).read_bytes())
    sign_windows_file(binary, directory, environment)
    installer = directory / f"DeviceProofAgent-{version}-windows-{architecture}.exe"
    mode = ["-DNATIVE_MESSAGING"] if native else []
    if 'window' in profile:
        mode.append('-DVERIFY_WINDOW')
    elif native and (configuration.parent / 'extension.zip').is_file():
        mode.append(f'-DBROWSER_BUNDLE={configuration.parent}')
    run(["makensis", "-V2", *mode, f"-DAPP_VERSION={version}", f"-DAPP_ARCH={architecture}", f"-DAGENT_BINARY={binary}",
         f"-DCONFIG_FILE={configuration}", f"-DOUTPUT_FILE={installer}",
         f"-DCROSS_SIGNER={Path(__file__).resolve()}", ROOT / "packaging/windows/installer.nsi"],
        env=dict(environment, DPA_SIGNING_DIRECTORY=str(directory)), cwd=ROOT)
    publish_windows_file(installer, directory, environment)


def main():
    parser = argparse.ArgumentParser(description="Create self-signed local test packages")
    commands = parser.add_subparsers(dest="platform", required=True)
    mac = commands.add_parser("macos")
    mac.add_argument("source", type=Path)
    mac.add_argument("output", type=Path)
    windows = commands.add_parser("windows")
    windows.add_argument("--arch", choices=["x64", "x86", "all"], default="all")
    bundle = commands.add_parser("windows-bundle", help="Wrap verified x64 and x86 installers without rebuilding them")
    bundle.add_argument("source", type=Path, help="Directory containing installers, SHA-256 files and signing certificate")
    commands.add_parser("uninstaller").add_argument("source", type=Path)
    options = parser.parse_args()
    if options.platform == "windows" and not os.environ.get("DPA_PACKAGE_CONFIG"):
        parser.error("DPA_PACKAGE_CONFIG must name a validated deployment configuration")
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
        elif options.platform == "windows-bundle":
            bundle_windows(options.source, directory, environment)
        else:
            architectures = ["x64", "x86"] if options.arch == "all" else [options.arch]
            for architecture in architectures:
                build_windows(directory, environment, architecture)
        run(["openssl", "x509", "-in", certificate, "-outform", "DER", "-out",
             DIST / f"DeviceProofAgent-{options.platform}-Installer.cer"])


if __name__ == "__main__":
    main()
