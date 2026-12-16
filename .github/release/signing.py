"""Provision the release environment once, or sign on an isolated GitHub macOS runner."""
import argparse
import base64
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packaging"))
import publisher

REPOSITORY = "yadasu-36/device-proof-agent"
ENVIRONMENT = "device-proof-release"
KEY = "DPA_PUBLISHER_KEY_B64"
PASSWORD = "DPA_PUBLISHER_PASSWORD"
IDENTITY = "Device Proof Agent Local Publisher"


def checked_record(password, encrypted, directory):
    if not re.fullmatch(rb"[a-zA-Z0-9_-]{32,}", password) or not encrypted.startswith(b"-----BEGIN ENCRYPTED PRIVATE KEY-----"):
        raise RuntimeError("Invalid encrypted signing record")
    path = directory / "publisher.enc"
    path.write_bytes(encrypted)
    path.chmod(0o600)
    actual = publisher.openssl("pkey", "-in", path, "-passin", "stdin", "-pubout", data=password + b"\n")
    if actual != publisher.public_key():
        raise RuntimeError("Signing identity differs from packaging/publisher.pem")
    publisher.openssl("x509", "-in", publisher.CERTIFICATE, "-checkend", "0", "-noout")
    return path


def api(endpoint, method="GET", body=None):
    args = ["gh", "api", "--hostname", "github.com", "--method", method, f"repos/{REPOSITORY}{endpoint}"]
    data = None
    if body is not None:
        args.extend(["--input", "-"])
        data = json.dumps(body).encode()
    return json.loads(subprocess.check_output(args, input=data))


def restrict_environment():
    path = f"/environments/{ENVIRONMENT}"
    environments = api("/environments?per_page=100")
    if environments["total_count"] > 100:
        raise RuntimeError("Check environment permissions manually before provisioning")
    existing = next((env for env in environments["environments"] if env["name"] == ENVIRONMENT), None)
    if existing is None or not existing.get("deployment_branch_policy"):
        if existing and existing.get("protection_rules"):
            raise RuntimeError("Refusing to change existing deployment rules")
        api(path, "PUT", {"deployment_branch_policy": {"protected_branches": False, "custom_branch_policies": True}})
    policy = api(path)["deployment_branch_policy"]
    if not policy or not policy["custom_branch_policies"]:
        raise RuntimeError("Expected custom branch policies for the release environment")
    policies = path + "/deployment-branch-policies"
    if api(policies)["total_count"] == 0:
        api(policies, "POST", {"name": "release", "type": "branch"})
    rules = api(policies)
    if rules["total_count"] != 1 or [(item["type"], item["name"]) for item in rules["branch_policies"]] != [("branch", "release")]:
        raise RuntimeError("Only the release branch may access the signing environment")


def configure():
    if os.environ.get("CI") or sys.platform != "darwin":
        raise RuntimeError("Run configure on the original signing Mac")
    os.environ.pop("GH_DEBUG", None)
    if not api("")["permissions"]["admin"]:
        raise RuntimeError("Repository administrator access is required to set environment secrets")
    password, encrypted = publisher.keychain().split(b"\n", 1)
    with tempfile.TemporaryDirectory() as tmp:
        checked_record(password, encrypted, Path(tmp))
    restrict_environment()
    # gh reads the values from stdin and encrypts them using the environment's public key.
    for name, value in [(KEY, base64.b64encode(encrypted)), (PASSWORD, password)]:
        result = subprocess.run(["gh", "secret", "set", name, "--env", ENVIRONMENT,
                                 "--repo", "github.com/" + REPOSITORY, "--app", "actions"],
                                input=value, capture_output=True)
        if result.returncode:
            raise RuntimeError(f"Failed to set {name} in {ENVIRONMENT}")
    saved = api(f"/environments/{ENVIRONMENT}/secrets?per_page=100")
    if not {KEY, PASSWORD}.issubset(item["name"] for item in saved["secrets"]):
        raise RuntimeError("The signing environment is incomplete")
    print("Both GitHub Actions secrets are configured for release")


def security_command(command):
    # Avoid keychain passwords in process arguments and logs.
    result = subprocess.run(["/usr/bin/security", "-i"], input=(command + "\n").encode(), capture_output=True)
    if result.returncode:
        raise RuntimeError("Temporary signing keychain operation failed")


def build():
    required = {"GITHUB_REPOSITORY": REPOSITORY, "GITHUB_REF": "refs/heads/release",
                "GITHUB_ACTIONS": "true", "RUNNER_ENVIRONMENT": "github-hosted", "RUNNER_OS": "macOS"}
    if sys.platform != "darwin" or any(os.environ.get(k) != v for k, v in required.items()):
        raise RuntimeError("Signing requires the GitHub-hosted release job")
    encoded = os.environ.pop(KEY, "")
    password = os.environ.pop(PASSWORD, "").encode("ascii")
    if not encoded or not password:
        raise RuntimeError("Missing signing secrets. Run python3 -B .github/release/signing.py configure on the signing Mac")
    encrypted = base64.b64decode(encoded, validate=True)
    original = subprocess.check_output(["security", "default-keychain", "-d", "user"], text=True).strip().strip('"')
    with tempfile.TemporaryDirectory(dir=os.environ["RUNNER_TEMP"]) as tmp:
        directory = Path(tmp)
        key = checked_record(password, encrypted, directory)
        archive = directory / "signer.p12"
        p12_password = secrets.token_urlsafe(40)
        result = subprocess.run([
            "openssl", "pkcs12", "-export", "-in", publisher.CERTIFICATE, "-inkey", key,
            "-passin", "stdin", "-passout", "env:DPA_IMPORT_PASS", "-name", IDENTITY,
            "-keypbe", "PBE-SHA1-3DES", "-certpbe", "PBE-SHA1-3DES", "-macalg", "sha1", "-out", archive,
        ], env=dict(os.environ, DPA_IMPORT_PASS=p12_password), input=password + b"\n", capture_output=True)
        if result.returncode:
            raise RuntimeError("Could not prepare the encrypted signing identity")
        chain = directory / "build.keychain-db"
        if any(char in str(directory) for char in '"\r\n\\'):
            raise RuntimeError("Unsupported temporary directory")
        unlock = secrets.token_urlsafe(36)
        security_command(f'create-keychain -p {unlock} "{chain}"')
        try:
            security_command(f'unlock-keychain -p {unlock} "{chain}"')
            subprocess.run(["security", "set-keychain-settings", "-lut", "3600", chain], check=True)
            subprocess.run(["security", "default-keychain", "-d", "user", "-s", chain], check=True)
            current = subprocess.check_output(["security", "default-keychain", "-d", "user"], text=True)
            if Path(current.strip().strip('"')).resolve() != chain.resolve():
                raise RuntimeError("Temporary keychain is not active")
            security_command(f'import "{archive}" -k "{chain}" -x -P {p12_password} -T /usr/bin/codesign')
            security_command(f'set-key-partition-list -S apple-tool:,apple:,codesign: -s -k {unlock} "{chain}"')
            publisher.keychain(password + b"\n" + encrypted)
            if publisher.keychain() != password + b"\n" + encrypted:
                raise RuntimeError("The hosted runner did not select the expected signing identity")
            env = dict(os.environ, DPA_SIGNING_IDENTITY=IDENTITY, DPA_PACKAGE_ARCH="universal2",
                       DPA_OUTPUT_DIR=str(ROOT / "dist"), PYTHONDONTWRITEBYTECODE="1")
            for name in ("DPA_PACKAGE_CONFIG", "DPA_NATIVE_PROFILE", "DPA_RELEASE", "DPA_LOCAL_TEST", "DPA_INSTALLER_IDENTITY"):
                env.pop(name, None)
            subprocess.run(["bash", "packaging/macos/build-package.sh"], cwd=ROOT, env=env, check=True)
            subprocess.run([sys.executable, "packaging/sign-package.py", "windows", "--arch", "all"],
                           cwd=ROOT, env=env, check=True)
        finally:
            subprocess.run(["security", "default-keychain", "-d", "user", "-s", original], check=False)
            subprocess.run(["security", "delete-keychain", chain], check=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["configure", "build"])
    try:
        if parser.parse_args().command == "configure":
            configure()
        else:
            build()
    except (RuntimeError, OSError, subprocess.CalledProcessError, ValueError) as error:
        raise SystemExit(str(error) if isinstance(error, RuntimeError) else "Signing setup failed. Check GitHub access, Keychain and build tools.")
