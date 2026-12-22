import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile

from publisher import CERTIFICATE, open_publisher, openssl, write_manifest


ROOT = Path(__file__).resolve().parents[1]
DIST = Path(os.environ.get("DPA_OUTPUT_DIR") or ROOT / "dist").resolve()


def run(arguments, **options):
    return subprocess.run(arguments, check=True, **options)


def sign_windows_file(path, directory, password):
    signed = directory / "signed.exe"
    certificate = directory / "publisher.pem"
    run(["osslsigncode", "sign", "-certs", certificate, "-key", directory / "publisher.enc",
         "-readpass", "-", "-h", "sha256", "-in", path, "-out", signed],
        input=(password + "\n").encode())
    run(["osslsigncode", "verify", "-CAfile", certificate, "-in", signed], stdout=subprocess.PIPE)
    signed.replace(path)


def cargo_metadata():
    return json.loads(run(["cargo", "metadata", "--locked", "--no-deps", "--format-version", "1"],
                          cwd=ROOT, stdout=subprocess.PIPE).stdout)


def publish_windows_file(installer, directory, password):
    sign_windows_file(installer, directory, password)
    output = DIST / installer.name
    installer.replace(output)
    digest = hashlib.sha256(output.read_bytes()).hexdigest()
    output.with_suffix(".exe.sha256").write_text(f"{digest}  {output.name}\n", encoding="ascii")
    print(output)


def bundle_windows(source, directory, password):
    version = cargo_metadata()["packages"][0]["version"]
    source = source.resolve(strict=True)
    certificate = source / "DeviceProofAgent-windows-Installer.cer"
    trusted = directory / "payload.pem"
    run(["openssl", "x509", "-inform", "DER", "-in", certificate, "-out", trusted])
    if openssl("x509", "-in", trusted, "-pubkey", "-noout") != openssl("x509", "-in", CERTIFICATE, "-pubkey", "-noout"):
        raise ValueError("Refusing to bundle installers from a different publisher")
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

    bundle = directory / "DeviceProofAgent-windows-latest.exe"
    run(["makensis", "-V2", f"-DAPP_VERSION={version}", *inputs, f"-DOUTPUT_FILE={bundle}",
         ROOT / "packaging/windows/universal.nsi"], cwd=ROOT)
    publish_windows_file(bundle, directory, password)
    write_manifest(DIST / bundle.name, version)
    if source != DIST:
        (DIST / certificate.name).write_bytes(certificate.read_bytes())


def build_windows(directory, password, architecture):
    metadata = cargo_metadata()
    version = metadata["packages"][0]["version"]
    cpu = {"x64": "x86_64", "x86": "i686"}[architecture]
    target = f"{cpu}-win7-windows-gnu"
    build = ["cargo", "build", "--release", "--locked", "--target", target]
    libraries = run(["rustc", "--print", "target-libdir", "--target", target], stdout=subprocess.PIPE, text=True).stdout.strip()
    source = os.environ.get("DPA_PACKAGE_CONFIG")
    configuration = Path(source).resolve(strict=True) if source else None
    profile = json.loads(configuration.read_bytes()) if configuration else {}
    window = configuration is None or "window" in profile
    mode = []
    build_environment = os.environ.copy()
    build_environment.pop("DPA_NATIVE_PROFILE", None)
    build_environment.pop("DPA_SYSTEM_SERVICE", None)
    if window:
        build_environment["DPA_SYSTEM_SERVICE"] = "window"
        mode.extend(["-DNATIVE_MESSAGING", "-DVERIFY_WINDOW"])
    else:
        mode.append(f"-DCONFIG_FILE={configuration}")
        if "extensionIds" in profile:
            build_environment["DPA_SYSTEM_SERVICE"] = "extension"
            mode.append("-DNATIVE_MESSAGING")
            if (configuration.parent / "extension.zip").is_file():
                mode.append(f"-DBROWSER_BUNDLE={configuration.parent}")
    if configuration:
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
    sign_windows_file(binary, directory, password)
    installer = directory / f"DeviceProofAgent-{version}-windows-{architecture}.exe"
    run(["makensis", "-V2", *mode, f"-DAPP_VERSION={version}", f"-DAPP_ARCH={architecture}", f"-DAGENT_BINARY={binary}",
         f"-DOUTPUT_FILE={installer}", f"-DCROSS_SIGNER={Path(__file__).resolve()}", ROOT / "packaging/windows/installer.nsi"],
        cwd=ROOT)
    publish_windows_file(installer, directory, password)
    return window


def main():
    parser = argparse.ArgumentParser(description="Sign packages with the pinned local publisher")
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
    DIST.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="dpa-sign-") as staging:
        directory = Path(staging)
        password = open_publisher(directory)
        if options.platform == "uninstaller":
            sign_windows_file(options.source, directory, password)
            return
        certificate = directory / "publisher.pem"
        if options.platform != "windows-bundle":
            run(["openssl", "x509", "-in", certificate, "-outform", "DER", "-out",
                 DIST / f"DeviceProofAgent-{options.platform}-Installer.cer"])
        if options.platform == "macos":
            tool = os.environ.get("DPA_RCODESIGN", ROOT / "target/signing-tools/bin/rcodesign")
            private_key = openssl("pkey", "-in", directory / "publisher.enc", "-passin", "stdin",
                                  data=(password + "\n").encode("ascii"))
            run([tool, "sign", "--pem-file", "/dev/stdin", "--timestamp-url", "none",
                 options.source, directory / "signed.pkg"], input=private_key + certificate.read_bytes())
            (directory / "signed.pkg").replace(options.output)
        elif options.platform == "windows-bundle":
            bundle_windows(options.source, directory, password)
        else:
            architectures = ["x64", "x86"] if options.arch == "all" else [options.arch]
            window_modes = [build_windows(directory, password, arch) for arch in architectures]
            if options.arch == "all" and all(window_modes):
                bundle_windows(DIST, directory, password)


if __name__ == "__main__":
    main()
