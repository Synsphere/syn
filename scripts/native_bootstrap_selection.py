"""Pure native release-lock selection; no subprocess, network or artifact code execution."""

from __future__ import annotations

import re
from collections import deque
from dataclasses import dataclass
from typing import Any
from urllib.parse import unquote, urlsplit

from packaging.markers import default_environment
from packaging.requirements import Requirement
from packaging.tags import compatible_tags, cpython_tags
from packaging.utils import canonicalize_name, parse_wheel_filename
from packaging.version import Version

from scripts.native_bootstrap_format import BootstrapError

BuildRefused = BootstrapError
MAX_LOCK = 1024**2
DIGEST = re.compile(r"[0-9a-f]{64}\Z")
MAX_PAYLOAD = 256 * 1024**2


def native_environment() -> dict[str, str]:
    value = default_environment()
    value.update(
        os_name="posix",
        sys_platform="linux",
        platform_system="Linux",
        platform_machine="x86_64",
        python_version="3.12",
        python_full_version="3.12.13",
        implementation_name="cpython",
        implementation_version="3.12.13",
        platform_python_implementation="CPython",
    )
    return value


def tag_ranks() -> dict[Any, int]:
    platforms = [f"manylinux_2_{minor}_x86_64" for minor in range(39, 4, -1)]
    platforms += [
        "manylinux2014_x86_64",
        "manylinux2010_x86_64",
        "manylinux1_x86_64",
        "linux_x86_64",
    ]
    tags = [
        *cpython_tags((3, 12), abis=["cp312"], platforms=platforms),
        *compatible_tags((3, 12), interpreter="cp312", platforms=platforms),
    ]
    return {tag: index for index, tag in reversed(list(enumerate(tags)))}


def exact_pins(raw: bytes) -> list[tuple[Requirement, set[str]]]:
    """Read the signed uv-export form, requiring hashes for every exact pin."""
    if not 0 < len(raw) <= MAX_LOCK:
        raise BuildRefused("Dependency lock exceeds its bound")
    rows: list[tuple[Requirement, set[str]]] = []
    requirement: Requirement | None = None
    hashes: set[str] = set()
    for line in raw.decode("utf-8").splitlines():
        line = line.strip().removesuffix("\\").strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("--hash=sha256:"):
            digest = line.removeprefix("--hash=sha256:")
            if requirement is None or not DIGEST.fullmatch(digest):
                raise BuildRefused("Invalid dependency hash")
            hashes.add(digest)
            continue
        if requirement is not None:
            if not hashes:
                raise BuildRefused("A dependency pin has no hash")
            rows.append((requirement, hashes))
        requirement = Requirement(line)
        pins = list(requirement.specifier)
        if requirement.url or len(pins) != 1 or pins[0].operator != "==":
            raise BuildRefused("Dependencies need exact non-URL version pins")
        hashes = set()
    if requirement is not None:
        if not hashes:
            raise BuildRefused("A dependency pin has no hash")
        rows.append((requirement, hashes))
    if not 0 < len(rows) <= 1024:
        raise BuildRefused("Invalid dependency count")
    return rows


def package_index(lock: dict[str, Any]) -> dict[tuple[str, str], dict[str, Any]]:
    rows = lock["package"]
    if type(rows) is not list or not 0 < len(rows) <= 1024:
        raise BuildRefused("Invalid source lock package count")
    indexed = {(canonicalize_name(row["name"]), str(Version(row["version"]))): row for row in rows}
    if len(indexed) != len(rows):
        raise BuildRefused("Ambiguous source lock package")
    return indexed


@dataclass(frozen=True)
class Artifact:
    distribution: str
    version: str
    name: str
    sha256: str
    size: int
    url: str
    source_build: bool


def selected_artifact(package: dict[str, Any], admitted_hashes: set[str] | None = None) -> Artifact:
    name, version = canonicalize_name(package["name"]), str(Version(package["version"]))
    ranks = tag_ranks()
    choices = []
    for row in package.get("wheels", []):
        filename = unquote(urlsplit(row["url"]).path.rsplit("/", 1)[-1])
        distribution, selected_version, _build, tags = parse_wheel_filename(filename)
        if canonicalize_name(distribution) != name or str(selected_version) != version:
            raise BuildRefused("Wheel identity differs from the source lock")
        compatible = tags & ranks.keys()
        if compatible:
            choices.append((min(ranks[tag] for tag in compatible), filename, row))
    source_build = not choices
    if choices:
        _rank, filename, row = min(choices, key=lambda item: (item[0], item[1]))
    else:
        row = package.get("sdist")
        if type(row) is not dict:
            raise BuildRefused("No admitted Linux binary or source distribution exists")
        filename = unquote(urlsplit(row["url"]).path.rsplit("/", 1)[-1])
    digest = row["hash"].removeprefix("sha256:")
    parsed = urlsplit(row["url"])
    if (
        not DIGEST.fullmatch(digest)
        or (admitted_hashes is not None and digest not in admitted_hashes)
        or parsed.scheme != "https"
        or parsed.netloc != "files.pythonhosted.org"
        or parsed.query
        or parsed.fragment
        or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.+\-]{0,180}", filename)
        or type(row["size"]) is not int
        or not 0 < row["size"] <= MAX_PAYLOAD
    ):
        raise BuildRefused("Dependency artifact differs from admitted source/hash/size")
    return Artifact(name, version, filename, digest, row["size"], row["url"], source_build)


def signed_runtime_selection(lock: dict[str, Any], raw: bytes) -> list[Artifact]:
    indexed = package_index(lock)
    selected = []
    for requirement, hashes in exact_pins(raw):
        if requirement.marker and not requirement.marker.evaluate(native_environment()):
            continue
        pin = next(iter(requirement.specifier)).version
        selected.append(
            selected_artifact(
                indexed[canonicalize_name(requirement.name), str(Version(pin))], hashes
            )
        )
    if len({row.distribution for row in selected}) != len(selected):
        raise BuildRefused("Ambiguous active native dependency")
    return selected


def runner_selection(lock: dict[str, Any], version: str) -> list[Artifact]:
    """Select only Potbot security/semantics and their exact locked dependencies."""
    indexed = package_index(lock)
    root = indexed["potbot", str(Version(version))]
    pending = deque(
        [
            *root.get("dependencies", []),
            *root["optional-dependencies"]["security"],
            *root["optional-dependencies"]["semantics"],
        ]
    )
    selected: dict[str, dict[str, Any]] = {}
    while pending:
        edge = pending.popleft()
        if edge.get("marker") and not Requirement("fixture; " + edge["marker"]).marker.evaluate(
            native_environment()
        ):
            continue
        name = canonicalize_name(edge["name"])
        matches = [
            row
            for (candidate, number), row in indexed.items()
            if candidate == name
            and (edge.get("version") is None or number == str(Version(edge["version"])))
        ]
        if len(matches) != 1 or edge.get("extra"):
            raise BuildRefused("Runner dependency needs explicit reconciliation")
        package = matches[0]
        if name in selected:
            if selected[name] != package:
                raise BuildRefused("Conflicting runner dependency versions")
            continue
        selected[name] = package
        pending.extend(package.get("dependencies", []))
    return [selected_artifact(selected[name]) for name in sorted(selected)]
