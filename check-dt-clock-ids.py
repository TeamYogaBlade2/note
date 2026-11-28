#!/usr/bin/env python3
"""Find unused MediaTek clock IDs and *_NR macros in included DT bindings.

The audit is intentionally scoped to drivers/clk/mediatek: for each driver
translation unit, follow local quoted includes, find its dt-bindings/clock
includes, and check only those binding headers against that driver's source
and local header dependencies. This avoids walking/scanning the whole kernel.

Only the Python standard library is required.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

SOURCE_SUFFIXES = {".c", ".h"}
DEFINE_RE = re.compile(r"^\s*#\s*define\s+(CLK_[A-Za-z0-9_]+)(?:\s+(.+?))?\s*$")
DEFINE_NAME_RE = re.compile(r"^(\s*#\s*define\s+)[A-Za-z_][A-Za-z0-9_]*")
INCLUDE_RE = re.compile(r'^\s*#\s*include\s*[<"]([^">]+)[">]')
SYMBOL_RE_TEMPLATE = r"(?<![A-Za-z0-9_])(?:{names})(?![A-Za-z0-9_])"
NR_SUFFIXES = ("_NR_CLK", "_NR")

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
    return name.endswith(NR_SUFFIXES)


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
        if value is None:
            continue
        defines.append(Define(name, value.strip(), header, line_no, is_nr_name(name)))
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
        "bindings": binding_reports,
        "unused_ids": unused_ids,
        "nr_macros": nr_macros,
    }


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
        print(f"  IDs: {binding['id_count']}, unused: {binding['unused_id_count']}, "
              f"_NR macros: {binding['nr_macro_count']}")

    print(f"\nUnused IDs ({len(report['unused_ids'])}):")
    for item in report["unused_ids"]:
        print(f"  {item['path']}:{item['line']}: {item['name']} = {item['value']}")
        for driver in item["drivers"]:
            print(f"      checked in: {driver}")

    print(f"\n_NR macros ({len(report['nr_macros'])}) "
          "(reported regardless of whether the driver references them):")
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
    args = parser.parse_args()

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
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print_report(report)

    if report["unused_ids"] or (args.fail_on_nr and report["nr_macros"]):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
