"""Build unsigned, fully offline-tested native bootstrap material; never sign it.

Only the explicit Ubuntu24.04/x86_64/CPython3.12 release builder runs commands.
Pure selection and envelope helpers are separately testable on other platforms.
The eventual independent signer consumes data, not this builder or its packages.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import re
import shutil
import signal
import stat
import subprocess
import sys
import threading
import tomllib
import urllib.request
import zipfile
from email.parser import BytesParser
from pathlib import Path
from typing import Any

from packaging.requirements import Requirement
from packaging.utils import canonicalize_name
from packaging.version import Version

from scripts.native_bootstrap_format import (
    MAX_EXPANDED_WHEEL,
    MAX_PAYLOAD,
    inspect_wheel,
)
from scripts.native_bootstrap_format import (
    records as manifest_records,
)
from scripts.native_bootstrap_selection import (
    Artifact,
    BuildRefused,
    exact_pins,
    runner_selection,
    signed_runtime_selection,
)
from scripts.stage_release import load_authority, verify_bundle
from syn_client.releases import ReleasePin

COMMIT = re.compile(r"[0-9a-f]{40}\Z")
DIGEST = re.compile(r"[0-9a-f]{64}\Z")
MAX_LOCK = 1024**2
MAX_COMMAND_LOG = 2 * 1024**2
MAX_WHEEL_METADATA = 256 * 1024


def canonical(value: Any) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode()


def sha(path: Path) -> str:
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def regular(path: Path, maximum: int) -> bytes:
    info = path.lstat()
    if path.is_symlink() or not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= maximum:
        raise BuildRefused("Missing, linked or oversized build input")
    raw = path.read_bytes()
    if len(raw) != info.st_size:
        raise BuildRefused("Build input changed while reading")
    return raw


def source_lock(root: Path, expected: str) -> dict[str, Any]:
    if not COMMIT.fullmatch(expected):
        raise BuildRefused("Select an exact released source SHA")
    actual = subprocess.check_output(
        ["git", "-C", str(root), "rev-parse", "HEAD"], text=True
    ).strip()
    dirty = subprocess.check_output(["git", "-C", str(root), "status", "--porcelain"], text=True)
    if actual != expected or dirty:
        raise BuildRefused("Release source checkout is not exact and clean")
    raw = subprocess.check_output(["git", "-C", str(root), "show", "HEAD:uv.lock"])
    if not 0 < len(raw) <= MAX_LOCK:
        raise BuildRefused("Released source lock exceeds its bound")
    return tomllib.loads(raw.decode())


def dependency_environment(work: Path) -> dict[str, str]:
    """Build children inherit no GitHub, signing, custody, provider or database token."""
    home, temporary = work / "home", work / "temporary"
    home.mkdir(exist_ok=True)
    temporary.mkdir(exist_ok=True)
    return {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(home),
        "LANG": "C.UTF-8",
        "TMPDIR": str(temporary),
        "UV_CACHE_DIR": str(work / "uv-cache"),
        "UV_PYTHON_DOWNLOADS": "never",
        "UV_OFFLINE": "1",
        "PIP_CONFIG_FILE": "/dev/null",
        "PIP_NO_INDEX": "1",
        "PYTHONNOUSERSITE": "1",
    }


def command(
    argv: list[str], environment: dict[str, str], work: Path, label: str, timeout: int = 240
) -> bytes:
    """Bound both streams during execution and own the complete Linux process group."""
    if not re.fullmatch(r"[a-z0-9-]{1,64}", label):
        raise BuildRefused("Invalid build diagnostic label")
    process = subprocess.Popen(
        argv,
        cwd=work,
        env=environment,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=os.name != "nt",
    )
    output = {"out": bytearray(), "err": bytearray()}
    lock, overflow = threading.Lock(), threading.Event()

    def stop():
        try:
            if os.name == "posix":
                os.killpg(process.pid, signal.SIGKILL)
            elif process.poll() is None:
                process.kill()
        except ProcessLookupError:
            pass

    def drain(name, stream):
        while block := stream.read(4096):
            with lock:
                left = MAX_COMMAND_LOG + 1 - sum(len(value) for value in output.values())
                output[name].extend(block[: max(0, left)])
                if sum(len(value) for value in output.values()) > MAX_COMMAND_LOG:
                    overflow.set()
                    stop()
                    return

    assert process.stdout is not None and process.stderr is not None
    threads = [
        threading.Thread(target=drain, args=(name, stream), daemon=True)
        for name, stream in (("out", process.stdout), ("err", process.stderr))
    ]
    for thread in threads:
        thread.start()
    timed_out = False
    try:
        process.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        stop()
        process.wait(timeout=5)
    except BaseException:
        stop()
        process.wait(timeout=5)
        raise
    finally:
        for thread in threads:
            thread.join(timeout=3)
        if any(thread.is_alive() for thread in threads):
            stop()
            for thread in threads:
                thread.join(timeout=3)
        process.stdout.close()
        process.stderr.close()
    for name, value in output.items():
        (work / (label + "." + name + ".log")).write_bytes(value)
    if (
        timed_out
        or overflow.is_set()
        or process.returncode
        or any(thread.is_alive() for thread in threads)
    ):
        raise BuildRefused("Bounded offline build/install failed: " + label)
    return bytes(output["out"])


def fetch(artifact: Artifact, directory: Path) -> Path:
    destination = directory / artifact.name
    if destination.exists():
        if (
            destination.is_symlink()
            or destination.stat().st_size != artifact.size
            or sha(destination) != artifact.sha256
        ):
            raise BuildRefused("Retained dependency bytes changed")
        return destination
    request = urllib.request.Request(artifact.url, headers={"Accept-Encoding": "identity"})
    with urllib.request.urlopen(request, timeout=60) as response, destination.open("xb") as output:
        total = 0
        digest = hashlib.sha256()
        while block := response.read(65536):
            total += len(block)
            if total > artifact.size:
                raise BuildRefused("Dependency download exceeds the pinned size")
            digest.update(block)
            output.write(block)
    if total != artifact.size or digest.hexdigest() != artifact.sha256:
        raise BuildRefused("Dependency download differs from the exact signed/source lock")
    return destination


def wheel_identity(path: Path) -> tuple[str, str]:
    inspect_wheel(path, maximum_expanded_bytes=MAX_EXPANDED_WHEEL)
    with zipfile.ZipFile(path) as archive:
        members = [
            row
            for row in archive.infolist()
            if row.filename.endswith(".dist-info/METADATA") and len(row.filename.split("/")) == 2
        ]
        if len(members) != 1 or not 0 < members[0].file_size <= MAX_WHEEL_METADATA:
            raise BuildRefused("Wheel metadata is missing, ambiguous or oversized")
        value = BytesParser().parsebytes(archive.read(members[0]))
    names, versions = value.get_all("Name", []), value.get_all("Version", [])
    if len(names) != 1 or len(versions) != 1 or not names[0] or not versions[0]:
        raise BuildRefused("Wheel identity metadata is missing or ambiguous")
    return canonicalize_name(names[0]), str(Version(versions[0]))


def built_wheel(directory: Path) -> Path:
    """Accept one regular wheel and only uv's exact generated ignore metadata."""
    entries = list(directory.iterdir())
    candidates = [path for path in entries if path.suffix == ".whl"]
    if len(candidates) != 1:
        raise BuildRefused("Source build did not produce one binary wheel")
    wheel = candidates[0]
    for path in entries:
        info = path.lstat()
        if path.is_symlink() or not stat.S_ISREG(info.st_mode):
            raise BuildRefused("Source build output is linked or not a regular file")
        if path == wheel:
            continue
        if path.name != ".gitignore" or regular(path, 1) != b"*":
            raise BuildRefused("Source build produced undeclared output")
    return wheel


def materialize(
    artifacts: list[Artifact], work: Path, uv: str, allowed_sources: set[str]
) -> tuple[list[Path], list[dict[str, Any]]]:
    download, wheels = work / "downloads", work / "built-wheels"
    download.mkdir(exist_ok=True)
    wheels.mkdir(exist_ok=True)
    environment = dependency_environment(work)
    selected, evidence = [], []
    for artifact in artifacts:
        key = artifact.distribution + "==" + artifact.version
        if artifact.source_build and key not in allowed_sources:
            raise BuildRefused("A source dependency has no explicit CI build selection: " + key)
        original = fetch(artifact, download)
        if artifact.source_build:
            output = wheels / artifact.distribution
            output.mkdir()
            command(
                [
                    uv,
                    "--no-config",
                    "build",
                    "--wheel",
                    "--offline",
                    "--no-build-isolation",
                    "--python",
                    sys.executable,
                    "--out-dir",
                    str(output),
                    str(original),
                ],
                environment,
                work,
                "build-" + artifact.distribution,
            )
            wheel = built_wheel(output)
        else:
            wheel = original
        if wheel_identity(wheel) != (artifact.distribution, artifact.version):
            raise BuildRefused("Built/downloaded wheel identity differs from the exact pin")
        selected.append(wheel)
        evidence.append(
            {
                "distribution": artifact.distribution,
                "version": artifact.version,
                "source_build": artifact.source_build,
                "input_name": artifact.name,
                "input_sha256": artifact.sha256,
                "wheel_name": wheel.name,
                "wheel_sha256": sha(wheel),
                "wheel_bytes": wheel.stat().st_size,
            }
        )
    return selected, evidence


def write_component(work: Path, component: str, version: str, wheels: list[Path]) -> dict[str, Any]:
    directory = work / component
    directory.mkdir()
    identities = {}
    for wheel in wheels:
        name, number = wheel_identity(wheel)
        if name in identities or wheel.name in {path.name for path in directory.iterdir()}:
            raise BuildRefused("Component wheel set contains an ambiguous distribution")
        identities[name] = number
        shutil.copyfile(wheel, directory / wheel.name)
    primary = "syn" if component == "syn" else "potbot"
    if identities.get(primary) != str(Version(version)):
        raise BuildRefused("Component primary version differs")
    pins = []
    for path in sorted(directory.iterdir()):
        name, number = wheel_identity(path)
        pins.append(f"{name}=={number} \\\n    --hash=sha256:{sha(path)}\n")
    requirements = directory / "requirements.txt"
    requirements.write_bytes("".join(pins).encode())
    exact_pins(regular(requirements, MAX_LOCK))
    records = [
        {"name": path.name, "sha256": sha(path), "bytes": path.stat().st_size}
        for path in sorted(directory.iterdir())
    ]
    manifest = {
        "schema": "potbot.native-bootstrap-release/1",
        "component": component,
        "version": version,
        "distribution": primary,
        "files": records,
    }
    manifest_records(manifest)
    raw = canonical(manifest)
    if len(raw) > 65536:
        raise BuildRefused("Component manifest exceeds its bound")
    (work / (component + "-manifest.json")).write_bytes(raw)
    return manifest


def offline_install(
    work: Path, component: str, version: str, client_version: str, runtime: dict[str, Any]
) -> dict[str, Any]:
    directory = work / component
    environment = dependency_environment(work)
    installed = work / (component + "-offline-venv")
    command(
        [sys.executable, "-I", "-B", "-m", "venv", str(installed)],
        environment,
        work,
        component + "-venv",
    )
    python = str(installed / "bin/python")
    command(
        [
            python,
            "-I",
            "-B",
            "-m",
            "pip",
            "--isolated",
            "--disable-pip-version-check",
            "install",
            "--no-index",
            "--no-input",
            "--no-compile",
            "--only-binary=:all:",
            "--require-hashes",
            "--find-links",
            str(directory),
            "-r",
            str(directory / "requirements.txt"),
        ],
        environment,
        work,
        component + "-install",
    )
    command(
        [python, "-I", "-B", "-m", "pip", "--isolated", "check"],
        environment,
        work,
        component + "-dependency-check",
    )
    # Exact metadata and the declared descriptor are observations after offline installation.
    primary = "syn" if component == "syn" else "potbot"
    probe = (
        "import importlib.metadata as m,json,sys; v=json.loads(sys.argv[1]); "
        "assert m.version(v['primary'])==v['version']; "
        "assert m.version('syn-client')==v['client']; "
        + (
            "import syn; print('exact versions passed')"
            if component == "syn"
            else "import potbot,jsonschema,cryptography,dbus_next; print('exact versions and imports passed')"
        )
    )
    command(
        [
            python,
            "-I",
            "-B",
            "-c",
            probe,
            canonical({"primary": primary, "version": version, "client": client_version}).decode(),
        ],
        environment,
        work,
        component + "-imports",
    )
    if component == "syn":
        observed = command(
            [python, "-I", "-B", "-m", "syn.server", "--describe-json"],
            environment,
            work,
            "syn-runtime-descriptor",
        )
        if json.loads(observed) != runtime:
            raise BuildRefused("Installed Syn runtime descriptor differs from the signed release")
    total = count = 0
    for parent, directories, files in os.walk(installed, followlinks=False):
        directories[:] = [name for name in directories if name != "__pycache__"]
        for name in files:
            path = Path(parent) / name
            if path.is_symlink():
                continue
            count += 1
            total += path.stat().st_size
            if total > 512 * 1024**2 or count > 30000:
                raise BuildRefused("Installed component exceeds the native tree bound")
    return {
        "offline_install": "passed",
        "dependency_check": "passed",
        "imports": "passed",
        "installed_bytes": total,
        "installed_files": count,
        "runtime_qualified": False,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--syn-directory", type=Path, required=True)
    parser.add_argument("--syn-version", required=True)
    parser.add_argument("--syn-source-root", type=Path, required=True)
    parser.add_argument("--syn-source", required=True)
    parser.add_argument("--syn-manifest-sha256", required=True)
    parser.add_argument("--authority", type=Path, required=True)
    parser.add_argument("--potbot-directory", type=Path, required=True)
    parser.add_argument("--potbot-source-root", type=Path, required=True)
    parser.add_argument("--potbot-source", required=True)
    parser.add_argument("--potbot-wheel-sha256", required=True)
    parser.add_argument("--work", type=Path, required=True)
    parser.add_argument("--uv", default="uv")
    parser.add_argument("--source-build", action="append", default=[])
    parser.add_argument("--candidate-potbot", action="store_true")
    args = parser.parse_args()
    # This module never accepts a signing key, including an inherited one.
    if any(
        name in os.environ
        for name in ("SYN_RELEASE_SIGNING_KEY_BASE64", "POTBOT_RELEASE_SIGNING_KEY_BASE64")
    ):
        raise BuildRefused("The unsigned builder must not receive a signing capability")
    if sys.platform != "linux" or sys.version_info[:2] != (3, 12) or os.uname().machine != "x86_64":
        raise BuildRefused("The native builder requires Linux x86_64 CPython3.12")
    host = platform.freedesktop_os_release()
    if host.get("ID") != "ubuntu" or host.get("VERSION_ID") != "24.04":
        raise BuildRefused("The native builder requires the declared Ubuntu24.04 host")
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", args.syn_version):
        raise BuildRefused("Select an exact stable Syn version")
    if args.work.exists():
        raise BuildRefused("Use a fresh build directory; never replace earlier material")
    for value in (args.syn_manifest_sha256, args.potbot_wheel_sha256):
        if not DIGEST.fullmatch(value):
            raise BuildRefused("Select independent full release digests")
    args.work = args.work.absolute()
    args.work.mkdir(parents=True)
    authority = load_authority(args.authority)
    if Version(args.syn_version) < Version("0.11.4"):
        raise BuildRefused("Native bootstrap requires Syn0.11.4 or newer")
    pin = ReleasePin(
        args.syn_version, args.syn_source, args.syn_manifest_sha256, authority.fingerprint
    )
    release = verify_bundle(args.syn_directory, pin, authority)
    syn_version = release.version
    runtime_descriptor = json.loads(release.canonical)["runtime"]
    if (
        "linux-x86_64" not in runtime_descriptor["runtime_platforms"]
        or "3.12" not in runtime_descriptor["python_versions"]
        or "operator" not in runtime_descriptor["node_modes"]
    ):
        raise BuildRefused("Signed Syn runtime does not declare the selected native role")
    potbot_raw = regular(args.potbot_directory / "release-manifest.json", 65536)
    potbot = json.loads(potbot_raw)
    potbot_version = potbot["version"]
    if not isinstance(potbot_version, str) or not re.fullmatch(
        r"[0-9]+\.[0-9]+\.[0-9]+(?:\.dev[0-9]+)?", potbot_version
    ):
        raise BuildRefused("Unsupported Potbot release version")
    if (
        potbot["tag"] != "v" + potbot_version
        or potbot["source_commit"] != args.potbot_source
        or potbot["source_state"] != "clean_commit"
        or potbot["clean_wheel_smoke"] != "passed"
    ):
        raise BuildRefused("Potbot input is not the exact clean tested source candidate/release")
    if Version(potbot_version) < Version("0.5.0.dev26"):
        raise BuildRefused(
            "Native bootstrap requires the metadata-compatible Potbot 0.5.0.dev26 or newer"
        )
    potbot_wheel = args.potbot_directory / f"potbot-{potbot_version}-py3-none-any.whl"
    if (
        potbot_wheel.is_symlink()
        or sha(potbot_wheel) != args.potbot_wheel_sha256
        or potbot["assets"].get(potbot_wheel.name) != args.potbot_wheel_sha256
    ):
        raise BuildRefused("Potbot wheel differs from the independent digest")
    syn_lock = source_lock(args.syn_source_root, args.syn_source)
    potbot_lock = source_lock(args.potbot_source_root, args.potbot_source)
    runtime_lock = regular(
        args.syn_directory / f"syn-runtime-requirements-{syn_version}.txt", MAX_LOCK
    )
    syn_artifacts = signed_runtime_selection(syn_lock, runtime_lock)
    runner_artifacts = runner_selection(potbot_lock, potbot_version)
    # The native role uses the maintained D-Bus adapter; it is already in Syn's signed default lock.
    if not any(row.distribution == "dbus-next" for row in runner_artifacts):
        runner_artifacts.append(
            next(row for row in syn_artifacts if row.distribution == "dbus-next")
        )
    allowed_sources = set()
    if len(args.source_build) > 16:
        raise BuildRefused("Too many source-build selections")
    for item in args.source_build:
        requirement = Requirement(item)
        if (
            requirement.url
            or requirement.marker
            or len(list(requirement.specifier)) != 1
            or next(iter(requirement.specifier)).operator != "=="
        ):
            raise BuildRefused("Source-build choices need exact dependency pins")
        if requirement.extras:
            raise BuildRefused("Source-build extras are unsupported")
        allowed_sources.add(
            canonicalize_name(requirement.name)
            + "=="
            + str(Version(next(iter(requirement.specifier)).version))
        )
    if subprocess.check_output([args.uv, "--version"], text=True).split()[:2] != ["uv", "0.12.23"]:
        raise BuildRefused("Release builds require reviewed uv0.12.23")
    syn_work, runner_work = args.work / "syn-build", args.work / "runner-build"
    syn_work.mkdir()
    runner_work.mkdir()
    syn_wheels, syn_evidence = materialize(syn_artifacts, syn_work, args.uv, allowed_sources)
    runner_wheels, runner_evidence = materialize(
        runner_artifacts, runner_work, args.uv, allowed_sources
    )
    client = args.syn_directory / f"syn_client-{syn_version}-py3-none-any.whl"
    runtime = args.syn_directory / f"syn-{syn_version}-py3-none-any.whl"
    syn_manifest = write_component(args.work, "syn", syn_version, [*syn_wheels, client, runtime])
    runner_manifest = write_component(
        args.work, "potbot-runner", potbot_version, [*runner_wheels, client, potbot_wheel]
    )
    combined = sum(
        row["bytes"] for manifest in (syn_manifest, runner_manifest) for row in manifest["files"]
    )
    if combined > MAX_PAYLOAD:
        raise BuildRefused("Combined components exceed the Root installer bound")
    installs = {
        component: offline_install(args.work, component, number, syn_version, runtime_descriptor)
        for component, number in (("syn", syn_version), ("potbot-runner", potbot_version))
    }
    report = {
        "profile": "potbot.native-bootstrap-build/1",
        "platform": "linux-x86_64-py312",
        "source_state": "clean_ci_potbot_candidate"
        if args.candidate_potbot
        else "pinned_release_bytes",
        "syn": {
            "version": syn_version,
            "source_commit": args.syn_source,
            "manifest_sha256": args.syn_manifest_sha256,
            "release_key_sha256": authority.fingerprint,
        },
        "potbot": {
            "version": potbot_version,
            "source_commit": args.potbot_source,
            "wheel_sha256": args.potbot_wheel_sha256,
            "manifest_sha256": hashlib.sha256(potbot_raw).hexdigest(),
        },
        "components": [syn_manifest, runner_manifest],
        "combined_file_bytes": combined,
        "dependency_builds": {"syn": syn_evidence, "potbot-runner": runner_evidence},
        "offline_installations": installs,
        "python": sys.version.split()[0],
        "uv": "0.12.23",
        "signed": False,
        "runtime_qualified": False,
    }
    (args.work / "build-report.json").write_bytes(canonical(report))
    print(
        json.dumps(
            {
                "profile": report["profile"],
                "combined_file_bytes": combined,
                "offline_installations": installs,
                "signed": False,
                "runtime_qualified": False,
            },
            sort_keys=True,
        )
    )


if __name__ == "__main__":
    main()
