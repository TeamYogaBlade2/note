#!/usr/bin/env python3
"""Audit MediaTek clock IDs and obsolete *_NR macros in included DT bindings.

The read-only audit is scoped to drivers/clk/mediatek: for each driver
translation unit, follow local quoted includes, find its dt-bindings/clock
includes, and check only those binding headers against that driver's source
and local header dependencies.

Opt-in --delete removes only count macros ending in *_NR / *_NR_CLK when
neither the associated driver translation units nor any in-tree consumer of
that exact binding header refers to them. Clock ID definitions are never
deletion candidates: unused IDs must be reviewed for dummy gate slots.

Only the Python standard library is required.
"""

from __future__ import annotations

import argparse
import json
import posixpath
import re
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

SOURCE_SUFFIXES = {".c", ".h"}
DEFINE_RE = re.compile(r"^\s*#\s*define\s+([A-Za-z_][A-Za-z0-9_]*)(?:\s+(.+?))?\s*$")
DEFINE_NAME_RE = re.compile(r"^(\s*#\s*define\s+)[A-Za-z_][A-Za-z0-9_]*")
INCLUDE_RE = re.compile(r'^\s*#\s*include\s*[<"]([^">]+)[">]')
SYMBOL_RE_TEMPLATE = r"(?<![A-Za-z0-9_])(?:{names})(?![A-Za-z0-9_])"
# Strip comments and string/character literals before matching C identifiers.
NON_CODE_RE = re.compile(
    r"/\*[\s\S]*?\*/|//[^\r\n]*|\"(?:\\.|[^\"\\])*\"|"
    r"'(?:\\.|[^'\\])*'"
)


@dataclass(frozen=True)
class Define:
    name: str
    value: str
    path: Path
    line: int
    is_nr: bool


def blank_non_code(match: re.Match[str]) -> str:
    return "".join("\n" if char == "\n" else " " for char in match.group(0))


def strip_non_code(text: str) -> str:
    return NON_CODE_RE.sub(blank_non_code, text)


def logical_lines(text: str) -> Iterable[tuple[int, str]]:
    """Join backslash-continued preprocessor lines, retaining start line."""
    pending = ""
    start = 1
    for line_no, line in enumerate(text.splitlines(), 1):
        if not pending:
            start = line_no
        stripped = line.rstrip()
        if stripped.endswith("\\"):
            pending += stripped[:-1] + " "
            continue
        yield start, pending + line
        pending = ""
    if pending:
        yield start, pending


def is_nr_name(name: str) -> bool:
    if name.endswith("_NR_CLK"):
        return True

    # Some clock IDs contain "_NR_" as part of their block name and may
    # themselves end in "_NR" (e.g. CLK_IMG1_DIP_NR_DIP_NR).  Those are IDs,
    # not count macros.  A bare *_NR count has no earlier _NR_ component.
    return name.endswith("_NR") and "_NR_" not in name


def read_text(path: Path) -> str | None:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        print(f"warning: cannot read {path}: {exc}", file=sys.stderr)
        return None


def source_files(driver_dir: Path) -> list[Path]:
    """Only enumerate C files and local headers under the MediaTek clock dir."""
    return sorted(
        path for path in driver_dir.rglob("*")
        if path.is_file() and path.suffix in SOURCE_SUFFIXES
    )


def include_targets(text: str) -> list[str]:
    """Return literal #include targets (comments do not start a directive)."""
    return [match.group(1).strip() for _, line in logical_lines(text)
            if (match := INCLUDE_RE.match(line))]


def resolve_local_include(source: Path, target: str, driver_dir: Path) -> Path | None:
    """Resolve a driver-local include without following headers outside driver_dir."""
    if target.startswith(("/", "<")):
        return None

    candidates = (source.parent / target, driver_dir / target)
    for candidate in candidates:
        try:
            resolved = candidate.resolve()
            resolved.relative_to(driver_dir)
        except (OSError, ValueError):
            continue
        if resolved.is_file() and resolved.suffix in SOURCE_SUFFIXES:
            return resolved
    return None


def binding_target(target: str, header_dir: Path) -> Path | None:
    marker = "dt-bindings/clock/"
    index = target.find(marker)
    if index < 0:
        return None

    relative = target[index + len(marker):]
    if not relative or ".." in Path(relative).parts:
        return None

    path = (header_dir / relative).resolve()
    try:
        path.relative_to(header_dir)
    except ValueError:
        return None
    return path if path.is_file() and path.suffix == ".h" else None


def collect_driver_units(driver_dir: Path, header_dir: Path) -> tuple[dict[Path, dict], int, int]:
    """Map each included binding header to driver TUs and their local dependencies."""
    all_files = source_files(driver_dir)
    texts: dict[Path, str] = {}
    for path in all_files:
        text = read_text(path)
        if text is not None:
            texts[path] = text

    # Each .c file is an independent MediaTek clock-driver translation unit.
    units: dict[Path, dict] = {}
    missing_bindings: set[str] = set()

    for source in sorted(path for path in texts if path.suffix == ".c"):
        visited: set[Path] = set()
        stack = [source]
        bindings: set[Path] = set()

        while stack:
            current = stack.pop()
            if current in visited:
                continue
            visited.add(current)
            current_text = texts.get(current)
            if current_text is None:
                continue

            for target in include_targets(current_text):
                binding = binding_target(target, header_dir)
                if binding:
                    bindings.add(binding)
                    continue
                if "dt-bindings/clock/" in target:
                    missing_bindings.add(target)
                    continue

                local = resolve_local_include(current, target, driver_dir)
                if local and local in texts and local not in visited:
                    stack.append(local)

        if bindings:
            units[source] = {
                "bindings": bindings,
                "dependencies": visited,
            }

    # Invert the TU map. A binding shared by multiple driver units is checked
    # against all of them, but never against unrelated MediaTek drivers.
    binding_units: dict[Path, list[Path]] = {}
    for source, unit in units.items():
        for binding in unit["bindings"]:
            binding_units.setdefault(binding, []).append(source)

    return ({binding: {"drivers": sorted(drivers),
                       "files": set().union(*(units[d]["dependencies"] for d in drivers))}
             for binding, drivers in binding_units.items()},
            len(all_files), len(units), len(missing_bindings))


def read_defines(header: Path) -> list[Define]:
    text = read_text(header)
    if text is None:
        return []

    defines: list[Define] = []
    code = strip_non_code(text)
    for line_no, line in logical_lines(code):
        match = DEFINE_RE.match(line)
        if not match:
            continue
        name, value = match.groups()
        is_nr = is_nr_name(name)
        if not is_nr and not name.startswith("CLK_"):
            continue
        if value is None:
            continue
        defines.append(Define(name, value.strip(), header, line_no, is_nr))
    return defines


def count_references(files: set[Path], defines: list[Define], root: Path) -> dict[str, dict[str, int]]:
    names = sorted({define.name for define in defines}, key=len, reverse=True)
    if not names:
        return {}

    symbol_re = re.compile(SYMBOL_RE_TEMPLATE.format(
        names="|".join(re.escape(name) for name in names)))
    uses: dict[str, dict[str, int]] = {name: {} for name in names}

    for path in sorted(files):
        text = read_text(path)
        if text is None:
            continue
        code = strip_non_code(text)
        # Ignore each macro's own definition name, but count aliases in its
        # replacement list (e.g. #define CLK_FOO CLK_BAR).
        code = "\n".join(DEFINE_NAME_RE.sub(r"\1 ", line)
                           for line in code.splitlines())
        relative = str(path.relative_to(root))
        for match in symbol_re.finditer(code):
            sites = uses[match.group(0)]
            sites[relative] = sites.get(relative, 0) + 1

    return uses


def audit(root: Path, header_dir: Path, driver_dir: Path) -> dict:
    binding_map, scanned_file_count, driver_count, missing_include_count = (
        collect_driver_units(driver_dir, header_dir))
    unused_ids: list[dict] = []
    nr_macros: list[dict] = []
    binding_reports: list[dict] = []

    for header in sorted(binding_map):
        info = binding_map[header]
        defines = read_defines(header)
        uses = count_references(info["files"], defines, root)
        unused_in_header: list[dict] = []
        nr_in_header: list[dict] = []

        for define in defines:
            sites = uses.get(define.name, {})
            record = {
                "name": define.name,
                "path": str(define.path.relative_to(root)),
                "line": define.line,
                "value": define.value,
                "reference_count": sum(sites.values()),
                "referenced_in": sites,
                "drivers": [str(path.relative_to(root)) for path in info["drivers"]],
            }
            if define.is_nr:
                nr_macros.append(record)
                nr_in_header.append(record)
            elif record["reference_count"] == 0:
                unused_ids.append(record)
                unused_in_header.append(record)

        binding_reports.append({
            "header": str(header.relative_to(root)),
            "drivers": [str(path.relative_to(root)) for path in info["drivers"]],
            "id_count": sum(not define.is_nr for define in defines),
            "unused_id_count": len(unused_in_header),
            "nr_macro_count": len(nr_in_header),
        })

    return {
        "driver_directory": str(driver_dir.relative_to(root)),
        "scanned_driver_file_count": scanned_file_count,
        "driver_count": driver_count,
        "binding_header_count": len(binding_map),
        "binding_include_count": sum(len(item["drivers"]) for item in binding_reports),
        "missing_binding_include_count": missing_include_count,
        "id_count": sum(item["id_count"] for item in binding_reports),
        "nr_macro_count": len(nr_macros),
        "unreferenced_nr_macro_count": sum(item["reference_count"] == 0 for item in nr_macros),
        "bindings": binding_reports,
        "unused_ids": unused_ids,
        "nr_macros": nr_macros,
    }


def git(root: Path, *args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    """Run Git from the kernel tree, preserving stdout/stderr for diagnostics."""
    result = subprocess.run(
        ["git", "-C", str(root), *args],
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if check and result.returncode != 0:
        detail = result.stderr.strip() or result.stdout.strip()
        raise RuntimeError(f"git {' '.join(args)} failed: {detail}")
    return result


def require_git_root(root: Path) -> None:
    result = git(root, "rev-parse", "--show-toplevel")
    git_root = Path(result.stdout.strip()).resolve()
    if git_root != root.resolve():
        raise RuntimeError(
            f"--root must be the Git worktree root (got {root}, Git root is {git_root})"
        )


def path_contents(root: Path, relative: str,
                  cache: dict[str, list[str]]) -> list[str]:
    """Return distinct worktree and index versions of a repository file."""
    if relative in cache:
        return cache[relative]

    variants: list[str] = []
    path = root / relative
    try:
        content = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        content = None
    if content is not None and "\0" not in content:
        variants.append(content)

    indexed = git(root, "show", f":{relative}", check=False)
    if indexed.returncode == 0 and "\0" not in indexed.stdout:
        if indexed.stdout not in variants:
            variants.append(indexed.stdout)

    cache[relative] = variants
    return variants


def resolve_binding_include(source: str, target: str) -> str | None:
    """Resolve a dt-bindings/clock include to a repository-relative path."""
    marker = "dt-bindings/clock/"
    if marker in target:
        suffix = target[target.index(marker):]
        resolved = posixpath.normpath(posixpath.join("include", suffix))
    elif source.startswith("include/dt-bindings/clock/"):
        resolved = posixpath.normpath(posixpath.join(posixpath.dirname(source), target))
    else:
        return None

    prefix = "include/dt-bindings/clock/"
    if not resolved.startswith(prefix) or not resolved.endswith(".h"):
        return None
    if ".." in Path(resolved).parts:
        return None
    return resolved


def grep_paths(root: Path, terms: list[str], cached: bool) -> set[str]:
    """Find tracked files containing any term, returning NUL-safe paths."""
    if not terms:
        return set()
    command = ["grep", "--full-name", "-l", "-z", "-F", "-I", "--no-color"]
    if cached:
        command.append("--cached")
    for term in terms:
        command.extend(("-e", term))
    command.extend(("--", "."))
    result = git(root, *command, check=False)
    if result.returncode not in (0, 1):
        detail = result.stderr.strip() or result.stdout.strip()
        raise RuntimeError(f"git grep for include consumers failed: {detail}")
    return {path for path in result.stdout.split("\0") if path}


def find_header_consumers(
    root: Path, headers: set[str], untracked_paths: list[str],
    content_cache: dict[str, list[str]],
) -> dict[str, set[str]]:
    """Find files that include each binding, including transitive binding headers.

    This is intentionally header-scoped.  A token such as CLK_TOP_NR_CLK is
    reused by many SoCs, so a use in a different SoC's translation unit must
    not keep an unrelated definition alive.
    """
    consumers = {header: {header} for header in headers}
    pending: dict[str, set[str]] = {header: {header} for header in headers}
    searched: dict[str, set[str]] = {}
    untracked_content: dict[str, str] = {}

    for relative in untracked_paths:
        variants = path_contents(root, relative, content_cache)
        if variants:
            untracked_content[relative] = variants[0]

    while pending:
        batch: dict[str, set[str]] = {}
        for target, origins in pending.items():
            new_origins = origins - searched.get(target, set())
            if new_origins:
                batch[target] = new_origins
                searched.setdefault(target, set()).update(new_origins)
        pending = {}
        if not batch:
            break

        basenames = sorted({Path(target).name for target in batch})
        found_paths: set[str] = set()
        for offset in range(0, len(basenames), 64):
            chunk = basenames[offset:offset + 64]
            for cached in (False, True):
                found_paths.update(grep_paths(root, chunk, cached))

        for relative, content in untracked_content.items():
            if any(name in content for name in basenames):
                found_paths.add(relative)

        for relative in sorted(found_paths):
            variants = path_contents(root, relative, content_cache)
            if not variants:
                continue
            for content in variants:
                for include in include_targets(content):
                    resolved = resolve_binding_include(relative, include)
                    if resolved not in batch:
                        continue
                    origins = batch[resolved]
                    for origin in origins:
                        consumers[origin].add(relative)

                    # A binding header may include another binding header.
                    # Follow that edge so consumers of the including header
                    # are also consumers of the inherited binding.
                    if relative.startswith("include/dt-bindings/clock/"):
                        pending.setdefault(relative, set()).update(origins)

    return consumers


def definition_line_map(
    root: Path, candidates: list[dict], content_cache: dict[str, list[str]],
) -> tuple[dict[tuple[str, int], tuple[str, str]],
           dict[tuple[str, str], list[dict]]]:
    """Map candidate definition lines in both worktree and index snapshots."""
    line_map: dict[tuple[str, int], tuple[str, str]] = {}
    locations: dict[tuple[str, str], list[dict]] = {}
    for item in candidates:
        relative = item["path"]
        name = item["name"]
        key = (relative, name)
        locations.setdefault(key, []).append({"path": relative, "line": item["line"]})
        for content in path_contents(root, relative, content_cache):
            lines = content.splitlines(keepends=True)
            for index, line in enumerate(lines):
                match = DEFINE_RE.match(strip_non_code(line))
                if not match or match.group(1) != name:
                    continue
                end = definition_end(lines, index, name)
                for line_no in range(index + 1, end + 1):
                    line_map[(relative, line_no)] = key
    return line_map, locations


def find_tree_references(
    root: Path, candidates: list[dict]
) -> tuple[dict[tuple[str, str], list[dict]],
           dict[tuple[str, str], set[tuple[str, str]]],
           dict[tuple[str, str], list[dict]]]:
    """Find references scoped to each binding header, plus macro dependencies."""
    content_cache: dict[str, list[str]] = {}
    untracked = [path for path in git(
        root, "ls-files", "--others", "--exclude-standard", "-z"
    ).stdout.split("\0") if path]

    headers = {item["path"] for item in candidates}
    consumers = find_header_consumers(root, headers, untracked, content_cache)
    candidate_lines, definition_locations = definition_line_map(
        root, candidates, content_cache
    )

    keys_by_name: dict[str, list[tuple[str, str]]] = {}
    for item in candidates:
        key = (item["path"], item["name"])
        keys_by_name.setdefault(item["name"], []).append(key)

    references: dict[tuple[str, str], list[dict]] = {key: [] for keys in keys_by_name.values() for key in keys}
    dependencies: dict[tuple[str, str], set[tuple[str, str]]] = {key: set() for keys in keys_by_name.values() for key in keys}

    def record_match(path: str, line_no: int, content: str, name: str) -> None:
        parent = candidate_lines.get((path, line_no))
        for key in keys_by_name.get(name, ()):
            # Only consider a textual use if this file actually includes the
            # binding header (directly or through another clock binding).
            if path not in consumers.get(key[0], set()):
                continue
            if parent is not None:
                if parent != key:
                    dependencies[parent].add(key)
                continue
            record = {"path": path, "line": line_no, "text": content.strip()}
            if record not in references[key]:
                references[key].append(record)

    names = sorted(keys_by_name)
    # Keep argv bounded for trees with unusually large binding headers.
    for offset in range(0, len(names), 64):
        chunk = names[offset:offset + 64]
        for cached in (False, True):
            command = ["grep"]
            if cached:
                command.append("--cached")
            command.extend(("-n", "-w", "-F", "-I", "--no-color"))
            for name in chunk:
                command.extend(("-e", name))
            command.extend(("--", "."))
            result = git(root, *command, check=False)
            if result.returncode not in (0, 1):
                detail = result.stderr.strip() or result.stdout.strip()
                raise RuntimeError(f"git grep failed: {detail}")

            for match_line in result.stdout.splitlines():
                parts = match_line.split(":", 2)
                if len(parts) != 3:
                    continue
                path, line_text, content = parts
                try:
                    line_no = int(line_text)
                except ValueError:
                    continue
                for name in chunk:
                    if re.search(rf"(?<![A-Za-z0-9_]){re.escape(name)}(?![A-Za-z0-9_])", content):
                        record_match(path, line_no, content, name)

    # `git grep` deliberately ignores untracked files. Include them in the
    # same header-scoped check.
    all_names_re = re.compile(
        SYMBOL_RE_TEMPLATE.format(names="|".join(re.escape(name) for name in names))
    ) if names else None
    for relative in untracked:
        variants = path_contents(root, relative, content_cache)
        for variant in variants:
            if all_names_re is None:
                break
            for line_no, line in enumerate(variant.splitlines(), 1):
                for match in all_names_re.finditer(line):
                    record_match(relative, line_no, line, match.group(0))

    return references, dependencies, definition_locations


def deletable_nr_macros(
    candidates: list[dict],
    references: dict[tuple[str, str], list[dict]],
    dependencies: dict[tuple[str, str], set[tuple[str, str]]],
    definition_locations: dict[tuple[str, str], list[dict]],
) -> tuple[list[dict], list[dict]]:
    """Keep dependencies of referenced macros, keyed by header and macro name."""
    retained = {key for key, matches in references.items() if matches}
    changed = True
    while changed:
        changed = False
        for parent in tuple(retained):
            for dependency in dependencies.get(parent, ()):
                if dependency not in retained:
                    retained.add(dependency)
                    changed = True

    eligible: list[dict] = []
    blocked: list[dict] = []
    for item in candidates:
        key = (item["path"], item["name"])
        if key in retained:
            reasons = list(references.get(key, ()))
            for parent, deps in dependencies.items():
                if parent in retained and key in deps:
                    for location in definition_locations.get(parent, ()):
                        reasons.append({
                            **location,
                            "text": "required by retained NR macro " + parent[1],
                        })
            blocked.append({**item, "tree_references": reasons})
        else:
            eligible.append(item)
    return eligible, blocked

def definition_end(lines: list[str], start: int, expected_name: str) -> int:
    """Return the exclusive end of a #define, including continued lines."""
    if start < 0 or start >= len(lines):
        raise RuntimeError(f"definition line {start + 1} is outside the file")

    logical = ""
    end = start
    while end < len(lines):
        physical = lines[end]
        logical += physical.rstrip("\r\n").rstrip()
        continued = physical.rstrip("\r\n").rstrip().endswith("\\")
        if continued:
            logical = logical[:-1] + " "
            end += 1
            continue
        end += 1
        break

    match = DEFINE_RE.match(strip_non_code(logical))
    if not match or match.group(1) != expected_name:
        raise RuntimeError(
            f"refusing to edit line {start + 1}: expected #define {expected_name}"
        )
    return end


def remove_definitions(header: Path, records: list[dict]) -> None:
    """Remove the requested complete macro definitions from one header."""
    with header.open("r", encoding="utf-8", newline="") as stream:
        original = stream.read()
    lines = original.splitlines(keepends=True)
    ranges: list[tuple[int, int, str]] = []

    seen_names: set[str] = set()
    for record in records:
        name = record["name"]
        if name in seen_names:
            raise RuntimeError(f"duplicate deletion request for {name} in {header}")
        seen_names.add(name)
        start = record["line"] - 1
        end = definition_end(lines, start, name)
        ranges.append((start, end, name))

    # Apply ranges from bottom to top so earlier line numbers remain valid.
    for start, end, _name in sorted(ranges, reverse=True):
        del lines[start:end]

    updated = "".join(lines)
    if updated == original:
        raise RuntimeError(f"no change produced for {header}")
    header.write_text(updated, encoding="utf-8", newline="")


def commit_message(header_relative: str, records: list[dict]) -> tuple[str, str]:
    stem = Path(header_relative).stem
    if stem.endswith("-clk"):
        stem = stem[:-4]
    subject = f"dt-bindings: clock: {stem}: Drop unused _NR macros"
    names = "\n".join(f"- {record['name']}" for record in records)
    body = (
        "Remove obsolete clock-count macros that are no longer referenced\n"
        "by in-tree sources. Clock ID definitions are left untouched.\n\n"
        "Removed definitions:\n"
        f"{names}"
    )
    return subject, body


def ensure_commit_targets_clean(root: Path, headers: list[str]) -> None:
    for header in headers:
        tracked = git(root, "ls-files", "--error-unmatch", "--", header, check=False)
        if tracked.returncode != 0:
            raise RuntimeError(f"cannot commit untracked binding header: {header}")
        diff = git(root, "diff", "--quiet", "HEAD", "--", header, check=False)
        if diff.returncode == 1:
            raise RuntimeError(
                f"refusing to commit {header}: it already has staged or unstaged changes"
            )
        if diff.returncode != 0:
            detail = diff.stderr.strip() or diff.stdout.strip()
            raise RuntimeError(f"cannot inspect {header}: {detail}")


def apply_deletions(
    root: Path,
    eligible: list[dict],
    commit: bool,
    signoff: bool,
) -> list[str]:
    by_header: dict[str, list[dict]] = {}
    for record in eligible:
        by_header.setdefault(record["path"], []).append(record)

    headers = sorted(by_header)
    if commit:
        # `git commit --only -- <path>` keeps unrelated staged work out of
        # these commits, but a pre-existing change in the target header would
        # be indistinguishable from this tool's edit.
        ensure_commit_targets_clean(root, headers)

    committed: list[str] = []
    for relative in headers:
        records = sorted(by_header[relative], key=lambda item: item["line"])
        header = root / relative
        remove_definitions(header, records)
        print(f"Deleted {len(records)} _NR macro(s) from {relative}", file=sys.stderr)

        if commit:
            subject, body = commit_message(relative, records)
            command = ["commit", "--only"]
            if signoff:
                command.append("--signoff")
            command.extend(("--message", subject, "--message", body, "--", relative))
            result = git(root, *command, check=False)
            if result.returncode != 0:
                detail = result.stderr.strip() or result.stdout.strip()
                raise RuntimeError(
                    f"commit failed for {relative}; its deletion remains in the worktree: {detail}"
                )
            head = git(root, "rev-parse", "--short", "HEAD").stdout.strip()
            committed.append(head)
            print(f"Committed {head}: {subject}", file=sys.stderr)

    return committed


def print_report(report: dict) -> None:
    print(f"Scanned {report['scanned_driver_file_count']} C/header files under "
          f"{report['driver_directory']}; found {report['driver_count']} driver "
          f"translation units with clock binding includes and "
          f"{report['binding_header_count']} distinct binding headers.")
    print(f"Found {report['id_count']} clock ID definitions.\n")

    for binding in report["bindings"]:
        print(f"{binding['header']}")
        for driver in binding["drivers"]:
            print(f"  driver: {driver}")
        nr_unused = sum(
            item["reference_count"] == 0 and item["path"] == binding["header"]
            for item in report["nr_macros"]
        )
        print(f"  IDs: {binding['id_count']}, unused: {binding['unused_id_count']}, "
              f"_NR macros: {binding['nr_macro_count']} (unreferenced: {nr_unused})")

    print(f"\nUnused IDs ({len(report['unused_ids'])}):")
    for item in report["unused_ids"]:
        print(f"  {item['path']}:{item['line']}: {item['name']} = {item['value']}")
        for driver in item["drivers"]:
            print(f"      checked in: {driver}")

    print(f"\n_NR macros ({len(report['nr_macros'])}) "
          "(reference counts cover the associated MediaTek driver sources):")
    for item in report["nr_macros"]:
        refs = item["reference_count"]
        print(f"  {item['path']}:{item['line']}: {item['name']} = {item['value']} "
              f"[{refs} reference(s)]")
        for path, count in sorted(item["referenced_in"].items()):
            print(f"      {path}: {count}")

    if report["missing_binding_include_count"]:
        print("\nWarning: could not resolve "
              f"{report['missing_binding_include_count']} dt-bindings/clock include(s).")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path.cwd(),
                        help="Linux source tree root (default: current directory)")
    parser.add_argument("--drivers", type=Path,
                        default=Path("drivers/clk/mediatek"),
                        help="MediaTek clock driver directory (default: drivers/clk/mediatek)")
    parser.add_argument("--headers", type=Path,
                        help="clock bindings directory (default: ROOT/include/dt-bindings/clock)")
    parser.add_argument("--json", action="store_true", help="output JSON")
    parser.add_argument("--fail-on-nr", action="store_true",
                        help="exit with status 1 when any *_NR[_CLK] macro is found")
    parser.add_argument("--delete", action="store_true",
                        help="delete unreferenced *_NR[_CLK] macros; never delete clock IDs")
    parser.add_argument("--commit", action="store_true",
                        help="with --delete, create one commit per binding header")
    parser.add_argument("--signoff", "--sign-off", dest="signoff", action="store_true",
                        help="add Signed-off-by to commits (requires --commit)")
    parser.add_argument("--yes", action="store_true",
                        help="skip the interactive confirmation for --delete")
    args = parser.parse_args()

    if args.commit and not args.delete:
        parser.error("--commit requires --delete")
    if args.signoff and not args.commit:
        parser.error("--signoff requires --commit")
    if args.yes and not args.delete:
        parser.error("--yes requires --delete")

    root = args.root.resolve()
    if not root.is_dir():
        parser.error(f"Linux source tree does not exist: {root}")

    driver_dir = args.drivers
    if not driver_dir.is_absolute():
        driver_dir = root / driver_dir
    driver_dir = driver_dir.resolve()
    if not driver_dir.is_dir():
        parser.error(f"MediaTek clock driver directory does not exist: {driver_dir}")
    try:
        driver_dir.relative_to(root)
    except ValueError:
        parser.error("MediaTek clock driver directory must be inside --root")

    if args.headers is None:
        header_dir = root / "include/dt-bindings/clock"
    else:
        header_dir = args.headers
        if not header_dir.is_absolute():
            header_dir = root / header_dir
    header_dir = header_dir.resolve()
    if not header_dir.is_dir():
        parser.error(f"clock bindings directory does not exist: {header_dir}")
    try:
        header_dir.relative_to(root)
    except ValueError:
        parser.error("clock bindings directory must be inside --root")

    report = audit(root, header_dir, driver_dir)

    remaining_nr_macros = report["nr_macros"]
    if args.delete:
        # _NR values describe a binding namespace's count; they are not clock
        # IDs. An NR macro is a candidate only when the relevant MediaTek
        # driver translation units do not reference it. The Git-tree scan
        # below then guards against consumers outside those translation units.
        nr_candidates = [item for item in report["nr_macros"]
                         if item["reference_count"] == 0]
        try:
            require_git_root(root)
            tree_references, nr_dependencies, nr_definition_locations = find_tree_references(
                root, nr_candidates
            )
        except (OSError, RuntimeError) as exc:
            parser.error(str(exc))

        eligible, blocked = deletable_nr_macros(
            nr_candidates, tree_references, nr_dependencies, nr_definition_locations
        )
        report["unused_nr_macros"] = nr_candidates
        report["deletion_candidates"] = eligible
        report["deletion_blocked_by_tree_references"] = blocked

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print_report(report)

    if args.delete:
        if blocked:
            print(
                f"\nNot deleting {len(blocked)} _NR macro(s): source-tree references were found.",
                file=sys.stderr,
            )
            for item in blocked:
                for reason in item["tree_references"][:5]:
                    print(
                        f"  {item['name']}: {reason['path']}:{reason['line']}: {reason['text']}",
                        file=sys.stderr,
                    )

        if not eligible:
            print("No safely deletable _NR macros found.", file=sys.stderr)
        else:
            print(
                f"\nReady to delete {len(eligible)} _NR macro(s) from "
                f"{len({item['path'] for item in eligible})} binding header(s):",
                file=sys.stderr,
            )
            for item in eligible:
                print(f"  {item['path']}:{item['line']}: {item['name']}", file=sys.stderr)

            if not args.yes:
                if not sys.stdin.isatty():
                    parser.error("--delete needs an interactive terminal or --yes")
                try:
                    answer = input("Proceed with deletion? [y/N] ").strip().lower()
                except EOFError:
                    answer = ""
                if answer not in ("y", "yes"):
                    print("Deletion cancelled.", file=sys.stderr)
                    return 1 if report["unused_ids"] or (args.fail_on_nr and report["nr_macros"]) else 0

            try:
                committed = apply_deletions(
                    root, eligible, commit=args.commit, signoff=args.signoff
                )
            except (OSError, RuntimeError) as exc:
                print(f"error: {exc}", file=sys.stderr)
                return 2
            deleted_definitions = {(item["path"], item["name"]) for item in eligible}
            remaining_nr_macros = [item for item in report["nr_macros"]
                                   if (item["path"], item["name"]) not in deleted_definitions]

            if args.commit:
                if committed:
                    print(
                        f"Created {len(committed)} commit(s), one per binding header.",
                        file=sys.stderr,
                    )
            else:
                print(
                    "Deletion applied to the worktree; no commits were created.",
                    file=sys.stderr,
                )

    if report["unused_ids"] or (args.fail_on_nr and remaining_nr_macros):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
