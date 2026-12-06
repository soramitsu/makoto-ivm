"""Locate the archives of one Rust Cargo build for the reference programs.

Every Rust comparison links a small reference program against archives from one Cargo
target directory: the `deps` directory of a build of the Rust workspace at a recorded
commit. Archives are selected through Cargo's fingerprints, so a reference program never
mixes two builds of the same crate. The archive digest is printed with each comparison
instead of being pinned, because the oracle is rebuilt from a frozen source snapshot.
"""
import hashlib
import json
from pathlib import Path


def _stamps(deps):
    return deps.parent / ".fingerprint"


def _dependencies(deps, dependent):
    """Archives `dependent` was compiled against, by crate name, from its Cargo fingerprint."""
    stamps = _stamps(deps)
    build = dependent.stem.removeprefix("lib")
    record = stamps / build / f"lib-{build.rsplit('-', 1)[0]}.json"
    if not record.is_file():
        return {}
    found = {}
    for _, crate, _, stamp in json.loads(record.read_bytes())["deps"]:
        digest = stamp.to_bytes(8, "little").hex()
        matches = [deps / f"lib{path.parent.name}.rlib" for path in stamps.glob(f"*/lib-{crate}")
                   if path.read_text().strip() == digest]
        matches = [path for path in matches if path.is_file()]
        if len(matches) == 1:
            found[crate] = matches[0]
    return found


def fingerprint_dependency(deps, dependent, crate):
    """Return the archive of `crate` in the dependency closure of the archive `dependent`."""
    seen = set()
    queue = [dependent]
    while queue:
        current = queue.pop(0)
        if current in seen:
            continue
        seen.add(current)
        direct = _dependencies(deps, current)
        if crate in direct:
            return direct[crate]
        queue.extend(direct.values())
    raise ValueError(f"{dependent.name} does not depend on {crate}")


def archive(deps, crate):
    """The single archive of `crate` in this build, or the one iroha_core links when several exist."""
    deps = Path(deps).resolve(strict=True)
    found = sorted(deps.glob(f"lib{crate}-*.rlib"))
    if len(found) == 1:
        return found[0]
    cores = sorted(deps.glob("libiroha_core-*.rlib"))
    if crate != "iroha_core" and len(cores) == 1:
        return fingerprint_dependency(deps, cores[0], crate)
    raise ValueError(f"expected one {crate} archive in {deps}, found {[p.name for p in found]}")


def digest(path):
    with Path(path).open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def describe(path):
    """One line naming the archive and its digest, for the comparison log."""
    return f"Rust archive {Path(path).name} sha256 {digest(path)}"
