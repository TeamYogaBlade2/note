#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Find init-section data that may outlive init in MediaTek clock drivers.

Run from a Linux source tree:
    python3 check_mtk_clk_init_lifetime.py /path/to/linux

The checker is intentionally conservative and scoped to drivers/clk/mediatek.
It looks for two classes of lifetime hazards:

  * Descriptor arrays referenced by mtk_clk_desc objects used by the common
    probe/remove helpers. Probe consumes them when it registers clocks (and
    can run late or after -EPROBE_DEFER); remove also re-reads them to find
    clock IDs. Their storage must survive init memory reclamation.
  * Descriptor types retained directly by runtime clock objects. In the
    current MediaTek implementation, gates, muxes, PLLs, and reset controllers
    retain pointers to their descriptor data. Selected nested objects (gate
    register layouts, mux parent-index tables, reset offset/index tables) are
    checked as well.
  * Parent-name arrays referenced by persistent mtk_composite / mtk_mux
    descriptors (including cpumuxes, which also use mtk_composite). CCF copies
    parent names into its own parent map during each registration, so the
    live clock does not retain the source pointer array. However, the MediaTek
    descriptor is consumed again by a deferred/late probe or a later
    unbind/rebind. An __initconst array can therefore be freed too early.

This is a source-pattern checker, not a C parser. Review every finding and use
compiler/sparse/runtime testing for final validation. It does not flag an
init-only parent-name array solely because it is passed to CCF once: it must
be referenced by a persistent descriptor used by the common probe path or by
a descriptor explicitly reused by register/unregister helper calls. Known
MTK initializer macros are listed explicitly; custom wrapper macros may need
to be added to the corresponding argument maps.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Iterable

TARGET_DIR = Path("drivers/clk/mediatek")

# mtk_clk_desc fields whose values are pointers to clock/reset descriptor data.
# For every field below, common remove walks the pointed-to descriptor(s),
# directly or through the matching unregister helper.
DESC_FIELDS = {
    "clks",
    "composite_clks",
    "divider_clks",
    "fixed_clks",
    "factor_clks",
    "mux_clks",
    "cpumuxes",
    "plls",
    "rst_desc",
    "clk_lock",
}

# These descriptors are retained by runtime MediaTek clock objects, rather
# than just being consumed during registration.
RUNTIME_RETAINED_TYPES = {
    "mtk_gate": (
        "clk-gate.c stores the descriptor in struct mtk_clk_gate::gate; "
        "clock operations dereference it at runtime",
    ),
    "mtk_mux": (
        "clk-mux.c stores the descriptor in struct mtk_clk_mux::data; "
        "clock operations dereference it at runtime",
    ),
    "mtk_pll_data": (
        "clk-pll.c stores the descriptor in struct mtk_clk_pll::data; "
        "PLL operations dereference it at runtime",
    ),
    "mtk_clk_rst_desc": (
        "reset.c stores the descriptor in struct mtk_clk_rst_data::desc; "
        "reset operations dereference it at runtime",
    ),
}

STRUCT_DECL_RE = re.compile(
    r"\bstatic\s+(?:(?:const|volatile|unsigned|signed|long|short)\s+)*"
    r"(?:(?:struct\s+(?P<struct_type>[A-Za-z_]\w*))|(?P<base_type>[A-Za-z_]\w*))"
    r"\s*(?:\*\s*(?:(?:const|volatile)\s*)?)*\s+"
    r"(?P<name>[A-Za-z_]\w*)\s*(?P<array>\[[^\]]*\])?\s*"
    r"(?P<annotation>__initconst|__initdata)\b"
)
DESC_DECL_RE = re.compile(
    r"\bstatic\s+(?:(?:const|volatile)\s+)*struct\s+mtk_clk_desc\s+"
    r"(?P<name>[A-Za-z_]\w*)\s*=\s*\{"
)
STRUCT_INIT_RE = re.compile(
    r"\bstatic\s+(?:(?:const|volatile)\s+)*struct\s+"
    r"(?P<type>[A-Za-z_]\w*)\s+(?P<name>[A-Za-z_]\w*)\s*"
    r"(?P<array>\[[^\]]*\])?\s*"
    r"(?:(?P<annotation>__initconst|__initdata)\s*)?=\s*\{"
)
FIELD_RE = re.compile(
    r"\.(?P<field>[A-Za-z_]\w*)\s*=\s*&?\s*(?P<value>[A-Za-z_]\w*)\b"
)
COMMON_PROBE_RE = re.compile(
    r"\.probe\s*=\s*mtk_clk_(?:simple|pdev)_probe\b|"
    r"\bmtk_clk_(?:simple|pdev)_probe\s*\("
)


@dataclass(frozen=True)
class Declaration:
    name: str
    ctype: str
    annotation: str
    line: int
    is_array: bool


@dataclass(frozen=True)
class Initializer:
    ctype: str
    body: str
    line: int
    is_array: bool
    annotation: str | None


@dataclass(frozen=True)
class Finding:
    path: str
    line: int
    symbol: str
    ctype: str
    annotation: str
    confidence: str
    reason: str


def mask_comments_and_literals(source: str) -> str:
    """Blank comments and string/character literals, preserving offsets/lines."""
    out = list(source)
    i = 0
    n = len(source)
    state = "code"

    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""

        if state == "code":
            if ch == "/" and nxt == "*":
                out[i] = out[i + 1] = " "
                i += 2
                state = "block_comment"
                continue
            if ch == "/" and nxt == "/":
                out[i] = out[i + 1] = " "
                i += 2
                state = "line_comment"
                continue
            if ch == '"':
                out[i] = " "
                state = "string"
            elif ch == "'":
                out[i] = " "
                state = "char"
            i += 1
            continue

        if state == "block_comment":
            if ch == "*" and nxt == "/":
                out[i] = out[i + 1] = " "
                i += 2
                state = "code"
            else:
                if ch != "\n":
                    out[i] = " "
                i += 1
            continue

        if state == "line_comment":
            if ch == "\n":
                state = "code"
            else:
                out[i] = " "
            i += 1
            continue

        # String / character literal. Preserve escaped newlines and offsets.
        if ch == "\\":
            out[i] = " " if ch != "\n" else ch
            if i + 1 < n:
                if source[i + 1] != "\n":
                    out[i + 1] = " "
                i += 2
            else:
                i += 1
            continue
        if (state == "string" and ch == '"') or (state == "char" and ch == "'"):
            out[i] = " "
            state = "code"
        elif ch != "\n":
            out[i] = " "
        i += 1

    return "".join(out)


def matching_brace(code: str, open_pos: int) -> int | None:
    depth = 0
    for i in range(open_pos, len(code)):
        if code[i] == "{":
            depth += 1
        elif code[i] == "}":
            depth -= 1
            if depth == 0:
                return i
    return None


def declarations(code: str) -> dict[str, Declaration]:
    result: dict[str, Declaration] = {}
    for match in STRUCT_DECL_RE.finditer(code):
        line = code.count("\n", 0, match.start()) + 1
        decl = Declaration(
            name=match.group("name"),
            ctype=match.group("struct_type") or match.group("base_type"),
            annotation=match.group("annotation"),
            line=line,
            is_array=match.group("array") is not None,
        )
        result[decl.name] = decl
    return result


def initializer_blocks(code: str, pattern: re.Pattern[str]) -> dict[str, Initializer]:
    result: dict[str, Initializer] = {}
    for match in pattern.finditer(code):
        open_pos = code.find("{", match.start())
        close_pos = matching_brace(code, open_pos)
        if close_pos is None:
            continue
        result[match.group("name")] = Initializer(
            ctype=match.group("type"),
            body=code[open_pos + 1 : close_pos],
            line=code.count("\n", 0, match.start()) + 1,
            is_array=match.group("array") is not None,
            annotation=match.group("annotation"),
        )
    return result


def descriptor_initializers(code: str) -> dict[str, str]:
    result: dict[str, str] = {}
    for match in DESC_DECL_RE.finditer(code):
        open_pos = code.find("{", match.start())
        close_pos = matching_brace(code, open_pos)
        if close_pos is None:
            continue
        result[match.group("name")] = code[open_pos + 1 : close_pos]
    return result


def referenced_descriptor_names(code: str) -> set[str]:
    """Find descriptors referenced by OF match data or platform IDs."""
    names: set[str] = set()
    # Typical pattern: { .compatible = "...", .data = &topck_desc }
    for match in re.finditer(r"\.data\s*=\s*&?\s*([A-Za-z_]\w*)\b", code):
        names.add(match.group(1))
    # Legacy platform_device_id tables carry the descriptor in driver_data.
    # A cast is commonly used because driver_data is an unsigned long.
    for match in re.finditer(
        r"\.driver_data\s*=\s*(?:\([^)]*\)\s*)?&?\s*([A-Za-z_]\w*)\b",
        code,
    ):
        names.add(match.group(1))
    return names


# The parent-name argument is the third parameter in the standard MTK
# composite initializers. The indexed mux helpers also take parent_index as
# their fourth parameter. Keep this list aligned with clk-mtk.h / clk-mux.h.
COMPOSITE_PARENT_MACROS = {
    "MUX": 2,
    "MUX_FLAGS": 2,
    "MUX_GATE": 2,
    "MUX_GATE_FLAGS": 2,
    "MUX_GATE_FLAGS_2": 2,
    "MUX_DIV_GATE": 2,
}
MTK_MUX_PARENT_MACROS = {
    "__GATE_CLR_SET_UPD_FLAGS": 2,
    "GATE_CLR_SET_UPD_FLAGS": 2,
    "GATE_CLR_SET_UPD_FLAGS_INDEXED": 2,
    "MUX_GATE_CLR_SET_UPD_FLAGS": 2,
    "MUX_GATE_CLR_SET_UPD_FLAGS_INDEXED": 2,
    "MUX_GATE_CLR_SET_UPD": 2,
    "MUX_GATE_CLR_SET_UPD_INDEXED": 2,
    "MUX_CLR_SET_UPD": 2,
    "MUX_CLR_SET": 2,
    "MUX_GATE_HWV_FENC_CLR_SET_UPD_FLAGS": 2,
    "MUX_GATE_HWV_FENC_CLR_SET_UPD": 2,
    "MUX_GATE_FENC_CLR_SET_UPD_FLAGS": 2,
    "MUX_GATE_FENC_CLR_SET_UPD": 2,
    "MUX_GATE_FENC_CLR_SET_UPD_INDEXED": 2,
}
MTK_MUX_PARENT_INDEX_MACROS = {
    "__GATE_CLR_SET_UPD_FLAGS": 3,
    "GATE_CLR_SET_UPD_FLAGS_INDEXED": 3,
    "MUX_GATE_CLR_SET_UPD_FLAGS_INDEXED": 3,
    "MUX_GATE_CLR_SET_UPD_INDEXED": 3,
    "MUX_GATE_FENC_CLR_SET_UPD_FLAGS": 3,
    "MUX_GATE_FENC_CLR_SET_UPD_INDEXED": 3,
}


def split_call_arguments(code: str, open_pos: int) -> tuple[list[str], int] | None:
    """Split a C call's arguments and return them plus its closing position."""
    pairs = {"(": ")", "[": "]", "{": "}"}
    stack = [")"]
    args: list[str] = []
    start = open_pos + 1

    for i in range(open_pos + 1, len(code)):
        ch = code[i]
        if ch in pairs:
            stack.append(pairs[ch])
        elif ch in ")]}" :
            if not stack or ch != stack[-1]:
                return None
            stack.pop()
            if not stack:
                tail = code[start:i].strip()
                if tail or args:
                    args.append(tail)
                return args, i
        elif ch == "," and len(stack) == 1:
            args.append(code[start:i].strip())
            start = i + 1

    return None


def macro_argument_symbols(body: str, argument_map: dict[str, int]) -> set[str]:
    """Collect simple identifier arguments from known initializer macros."""
    names: set[str] = set()
    if not argument_map:
        return names

    call_re = re.compile(
        r"\b(?P<name>" + "|".join(map(re.escape, argument_map)) + r")\s*\("
    )
    for match in call_re.finditer(body):
        parsed = split_call_arguments(body, body.find("(", match.start()))
        if not parsed:
            continue
        args, _ = parsed
        index = argument_map[match.group("name")]
        if index >= len(args):
            continue
        symbol = re.fullmatch(r"(?:&\s*)?([A-Za-z_]\w*)", args[index].strip())
        if symbol:
            names.add(symbol.group(1))
    return names


def call_argument_symbols(code: str, function: str, index: int) -> set[str]:
    """Return simple identifier arguments at an index for a named C call."""
    names: set[str] = set()
    call_re = re.compile(r"\b" + re.escape(function) + r"\s*\(")
    for match in call_re.finditer(code):
        parsed = split_call_arguments(code, code.find("(", match.start()))
        if not parsed or index >= len(parsed[0]):
            continue
        symbol = re.fullmatch(
            r"(?:&\s*)?([A-Za-z_]\w*)", parsed[0][index].strip()
        )
        if symbol:
            names.add(symbol.group(1))
    return names


def initializer_pointer_symbols(
    initializer: Initializer,
    field: str,
    macro_arguments: dict[str, int],
) -> set[str]:
    """Read a descriptor pointer from designated fields and known macros."""
    names = {
        match.group("value")
        for match in FIELD_RE.finditer(initializer.body)
        if match.group("field") == field
    }
    names.update(macro_argument_symbols(initializer.body, macro_arguments))
    return names


def scan_file(path: Path, root: Path) -> list[Finding]:
    raw = path.read_text(encoding="utf-8", errors="replace")
    code = mask_comments_and_literals(raw)
    decls = declarations(code)
    descs = descriptor_initializers(code)
    typed_inits = initializer_blocks(code, STRUCT_INIT_RE)
    referenced_descs = referenced_descriptor_names(code)
    has_common_probe = bool(COMMON_PROBE_RE.search(code))

    findings: dict[str, Finding] = {}

    def add(decl: Declaration, confidence: str, reason: str) -> None:
        findings[decl.name] = Finding(
            path=str(path.relative_to(root)),
            line=decl.line,
            symbol=decl.name,
            ctype=decl.ctype + ("[]" if decl.is_array else ""),
            annotation=decl.annotation,
            confidence=confidence,
            reason=reason,
        )

    # Directly retained descriptor pointers: these are unsafe independently
    # of whether a remove callback exists.
    for decl in decls.values():
        if decl.ctype in RUNTIME_RETAINED_TYPES:
            # Require evidence that this type participates in a registration
            # path in this file; avoids reporting unrelated dead declarations.
            registration = {
                "mtk_gate": r"\bmtk_clk_register_gates\s*\(|\.clks\s*=",
                "mtk_mux": r"\bmtk_clk_register_muxes\s*\(|\.mux_clks\s*=",
                "mtk_pll_data": r"\bmtk_clk_register_plls\s*\(|\.plls\s*=",
                "mtk_clk_rst_desc": r"\bmtk_register_reset_controller_with_dev\s*\(|\.rst_desc\s*=",
            }[decl.ctype]
            if re.search(registration, code):
                add(decl, "HIGH", RUNTIME_RETAINED_TYPES[decl.ctype])

    # The gate descriptor points to register-layout objects which are also
    # dereferenced by runtime gate callbacks. Catch init-only layout objects.
    has_gate_registration = bool(
        re.search(r"\bmtk_clk_register_gates\s*\(|\.clks\s*=", code)
    )
    if has_gate_registration:
        for decl in decls.values():
            if decl.ctype != "mtk_gate_regs":
                continue
            if re.search(r"&\s*" + re.escape(decl.name) + r"\b", code):
                add(
                    decl,
                    "HIGH",
                    "a registered mtk_gate descriptor references this register-layout "
                    "object, and runtime gate operations dereference gate->regs",
                )

    # Follow selected pointers embedded in retained descriptor objects.
    # reset.c keeps mtk_clk_rst_desc and dereferences rst_bank_ofs/rst_idx_map;
    # clk-mux.c keeps mtk_mux and dereferences parent_index at runtime.
    nested_fields = {
        "mtk_clk_rst_desc": {"rst_bank_ofs", "rst_idx_map"},
        "mtk_mux": {"parent_index"},
    }
    for owner_name, initializer in typed_inits.items():
        owner_type = initializer.ctype
        fields = nested_fields.get(owner_type)
        if not fields:
            continue
        for field_match in FIELD_RE.finditer(initializer.body):
            if field_match.group("field") not in fields:
                continue
            target = decls.get(field_match.group("value"))
            if target:
                add(
                    target,
                    "HIGH",
                    f"{owner_name}.{field_match.group('field')} is retained and "
                    f"dereferenced through struct {owner_type} at runtime",
                )

    # Indexed mux macros may assign parent_index positionally, so also match
    # explicit designated initializers outside the simple block parser.
    for decl in decls.values():
        if re.search(r"\.parent_index\s*=\s*&?\s*" +
                      re.escape(decl.name) + r"\b", code):
            if re.search(r"\bmtk_clk_register_muxes\s*\(|\.mux_clks\s*=", code):
                add(
                    decl,
                    "HIGH",
                    "this array is assigned to mtk_mux.parent_index, which "
                    "clk-mux.c dereferences after registration",
                )

    # The common helper consumes descriptor data during probe. Probe may be
    # retried after -EPROBE_DEFER, so init-only data is unsafe even when the
    # driver has no remove callback. If remove exists, the same descriptor is
    # also consumed again while unregistering clocks.
    if has_common_probe:
        for desc_name, body in descs.items():
            # Descriptor must actually be referenced by the match-data table.
            if desc_name not in referenced_descs:
                continue
            for field_match in FIELD_RE.finditer(body):
                field = field_match.group("field")
                value = field_match.group("value")
                if field not in DESC_FIELDS:
                    continue
                decl = decls.get(value)
                if decl:
                    add(
                        decl,
                        "HIGH",
                        f"{desc_name}.{field} points to this object; "
                        "the common probe helper iterates this descriptor; "
                        "a deferred/late probe can run after init memory is "
                        "reclaimed, and the common remove helper also "
                        "re-reads it when present",
                    )

            # The mtk_clk_desc itself is fetched again during remove, so it
            # must not be discarded with init memory either.
            desc_decl = decls.get(desc_name)
            if desc_decl:
                add(
                    desc_decl,
                    "HIGH",
                    "the descriptor is match data for a common probe driver "
                    "and must remain available for deferred/late probe; "
                    "the remove helper also fetches it again when present",
                )

    # A common-helper descriptor is re-read on a later probe. CCF copies
    # parent_names into clk_core's parent map at registration, but the MTK
    # descriptor's pointer is consumed again when the clock provider is
    # registered after a deferred probe or after unbind/rebind. Both regular
    # composite clocks and CPU muxes use struct mtk_composite.
    persistent_composite_arrays: set[str] = set()
    persistent_mux_arrays: set[str] = set()
    if has_common_probe:
        for desc_name, body in descs.items():
            if desc_name not in referenced_descs:
                continue
            for field_match in FIELD_RE.finditer(body):
                field = field_match.group("field")
                target = field_match.group("value")
                if field in {"composite_clks", "cpumuxes"}:
                    persistent_composite_arrays.add(target)
                elif field == "mux_clks":
                    persistent_mux_arrays.add(target)

    # Also recognize drivers that call the registration/unregistration
    # helpers directly instead of using struct mtk_clk_desc.
    direct_helper_pairs = (
        ("mtk_clk_register_composites", "mtk_clk_unregister_composites",
         1, 0, persistent_composite_arrays),
        ("mtk_clk_register_cpumuxes", "mtk_clk_unregister_cpumuxes",
         2, 0, persistent_composite_arrays),
        ("mtk_clk_register_muxes", "mtk_clk_unregister_muxes",
         1, 0, persistent_mux_arrays),
    )
    for register, unregister, register_index, unregister_index, persistent \
            in direct_helper_pairs:
        if re.search(r"\b" + register + r"\s*\(", code) and \
                re.search(r"\b" + unregister + r"\s*\(", code):
            # Registration APIs place the descriptor at different argument
            # indexes: cpumuxes takes both `dev` and `node` before the table.
            registered = call_argument_symbols(code, register, register_index)
            unregistered = call_argument_symbols(code, unregister,
                                                 unregister_index)
            persistent.update(registered & unregistered)

    # mtk_composite.parent_names is set by MUX/MUX_FLAGS/MUX_GATE* macros;
    # mtk_mux.parent_names is set by the indexed/non-indexed mux helpers.
    # Follow only descriptors known to be persistent or re-used by both
    # registration and unregistration. This avoids treating a one-shot CCF
    # parent_names input as an init-lifetime bug.
    for owner_name, initializer in typed_inits.items():
        if initializer.ctype == "mtk_composite":
            if owner_name not in persistent_composite_arrays:
                continue
            parent_arrays = initializer_pointer_symbols(
                initializer, "parent_names", COMPOSITE_PARENT_MACROS
            )
        elif initializer.ctype == "mtk_mux":
            if owner_name not in persistent_mux_arrays:
                continue
            parent_arrays = initializer_pointer_symbols(
                initializer, "parent_names", MTK_MUX_PARENT_MACROS
            )
        else:
            continue

        # If the descriptor table itself is init-only, its own lifetime
        # finding is the relevant one. Do not report its nested parent_names
        # as though they independently outlive that table.
        if initializer.annotation:
            continue

        for parent_array in parent_arrays:
            decl = decls.get(parent_array)
            if decl:
                add(
                    decl,
                    "HIGH",
                    f"persistent {initializer.ctype} descriptor {owner_name} "
                    "stores this parent_names pointer; CCF copies the names "
                    "during registration, but a later/deferred probe or "
                    "unbind/rebind re-reads the MTK descriptor and can "
                    "dereference this freed init-only array",
                )

        # The indexed MTK mux helper stores and dereferences parent_index at
        # runtime. Unlike parent_names, this table is not copied by CCF.
        if initializer.ctype == "mtk_mux":
            parent_indexes = initializer_pointer_symbols(
                initializer, "parent_index", MTK_MUX_PARENT_INDEX_MACROS
            )
            for parent_index in parent_indexes:
                decl = decls.get(parent_index)
                if decl:
                    add(
                        decl,
                        "HIGH",
                        f"persistent mtk_mux descriptor {owner_name} stores "
                        "this parent_index pointer; clk-mux.c dereferences "
                        "the table in runtime mux operations",
                    )

    # Also handle legacy/custom remove code that calls MTK unregister helpers
    # directly rather than using mtk_clk_desc.
    unregister_calls = {
        "mtk_gate": r"\bmtk_clk_unregister_gates\s*\(",
        "mtk_composite": r"\bmtk_clk_unregister_composites\s*\(|"
        r"\bmtk_clk_unregister_cpumuxes\s*\(",
        "mtk_clk_divider": r"\bmtk_clk_unregister_dividers\s*\(",
        "mtk_fixed_clk": r"\bmtk_clk_unregister_fixed_clks\s*\(",
        "mtk_fixed_factor": r"\bmtk_clk_unregister_factors\s*\(",
        "mtk_mux": r"\bmtk_clk_unregister_muxes\s*\(",
        "mtk_pll_data": r"\bmtk_clk_unregister_plls\s*\(",
    }
    for decl in decls.values():
        pattern = unregister_calls.get(decl.ctype)
        if pattern and re.search(pattern, code):
            add(
                decl,
                "MEDIUM",
                "init-only object is in a source file that explicitly calls the "
                "matching unregister helper; verify that the call uses this object",
            )

    return sorted(findings.values(), key=lambda item: (item.line, item.symbol))


def run_self_tests() -> int:
    fixtures = {
        "cpumux_common_remove": r'''
            static const struct mtk_composite cpu_muxes[] __initconst = { };
            static const struct mtk_clk_desc infra_desc = {
                .cpumuxes = cpu_muxes,
                .num_cpumuxes = ARRAY_SIZE(cpu_muxes),
            };
            static const struct of_device_id match[] = {
                { .compatible = "x", .data = &infra_desc },
            };
            static struct platform_driver drv = {
                .probe = mtk_clk_simple_probe,
                .remove = mtk_clk_simple_remove,
            };
        ''',
        "mt8167_top_muxes_regression": r'''
            static struct mtk_composite top_muxes[] __initdata = { };
            static const struct mtk_clk_desc topck_desc = {
                .composite_clks = top_muxes,
            };
            static const struct of_device_id match[] = {
                { .data = &topck_desc },
            };
            static struct platform_driver drv = {
                .probe = mtk_clk_simple_probe, .remove = mtk_clk_simple_remove,
            };
        ''',
        "mt8516_multiple_descriptor_regression": r'''
            static const struct mtk_fixed_clk fixed_clks[] __initconst = { };
            static const struct mtk_fixed_factor top_divs[] __initconst = { };
            static struct mtk_composite top_muxes[] __initdata = { };
            static const struct mtk_composite ifr_muxes[] __initconst = { };
            static const struct mtk_clk_desc topck_desc = {
                .fixed_clks = fixed_clks, .factor_clks = top_divs,
                .composite_clks = top_muxes,
            };
            static const struct mtk_clk_desc infra_desc = {
                .composite_clks = ifr_muxes,
            };
            static const struct of_device_id match[] = {
                { .data = &topck_desc }, { .data = &infra_desc },
            };
            static struct platform_driver drv = {
                .probe = mtk_clk_simple_probe, .remove = mtk_clk_simple_remove,
            };
        ''',
        "fixed_factor_common_remove": r'''
            static const struct mtk_fixed_factor divs[] __initconst = { };
            static const struct mtk_clk_desc desc = { .factor_clks = divs };
            static const struct of_device_id match[] = {
                { .data = &desc },
            };
            static struct platform_driver drv = {
                .probe = mtk_clk_pdev_probe,
                .remove = mtk_clk_pdev_remove,
            };
        ''',
        "common_probe_without_remove_still_needs_descriptor": r'''
            static const struct mtk_gate gates[] __initconst = { };
            static const struct mtk_clk_desc desc = { .clks = gates };
            static const struct of_device_id match[] = { { .data = &desc } };
            static struct platform_driver drv = {
                .probe = mtk_clk_simple_probe,
            };
        ''',
        "platform_id_common_remove": r'''
            static const struct mtk_fixed_factor divs[] __initconst = { };
            static const struct mtk_clk_desc desc = { .factor_clks = divs };
            static const struct platform_device_id ids[] = {
                { .name = "x", .driver_data = (kernel_ulong_t)&desc },
                { }
            };
            static struct platform_driver drv = {
                .probe = mtk_clk_pdev_probe,
                .remove = mtk_clk_pdev_remove,
                .id_table = ids,
            };
        ''',
        "runtime_gate_retention": r'''
            static const struct mtk_gate gates[] __initconst = { GATE_X(&regs) };
            static const struct mtk_gate_regs regs __initconst = { };
            static struct platform_driver drv = { .probe = mtk_clk_simple_probe };
            static const struct mtk_clk_desc desc = { .clks = gates };
        ''',
        "reset_nested_array": r'''
            static const u16 rst_offsets[] __initconst = { 0x10, 0x14 };
            static const struct mtk_clk_rst_desc rst_desc = {
                .version = MTK_RST_SIMPLE, .rst_bank_ofs = rst_offsets,
            };
            static const struct mtk_clk_desc desc = { .rst_desc = &rst_desc };
            static const struct of_device_id match[] = { { .data = &desc } };
            static struct platform_driver drv = {
                .probe = mtk_clk_simple_probe, .remove = mtk_clk_simple_remove,
            };
        ''',
        "persistent_composite_parent_names": r'''
            static const char * const persistent_parents[] __initconst = {
                "p0", "p1"
            };
            static const char * const unrelated_parents[] __initconst = { "u0" };
            static const struct mtk_composite muxes[] = {
                MUX(0, "mux", persistent_parents, 0x0, 0, 1),
            };
            static const struct mtk_clk_desc desc = {
                .composite_clks = muxes,
            };
            static const struct of_device_id match[] = { { .data = &desc } };
            static struct platform_driver drv = {
                .probe = mtk_clk_simple_probe,
                .remove = mtk_clk_simple_remove,
            };
        ''',
        "persistent_cpumux_parent_names": r'''
            static const char * const cpu_parents[] __initconst = { "p0", "p1" };
            static const struct mtk_composite cpu_muxes[] = {
                MUX(0, "cpu_mux", cpu_parents, 0x0, 0, 1),
            };
            static const struct mtk_clk_desc desc = { .cpumuxes = cpu_muxes };
            static const struct of_device_id match[] = { { .data = &desc } };
            static struct platform_driver drv = {
                .probe = mtk_clk_simple_probe,
                .remove = mtk_clk_simple_remove,
            };
        ''',
        "persistent_composite_parent_names_without_remove": r'''
            static const char * const parents[] __initconst = { "p0", "p1" };
            static const struct mtk_composite muxes[] = {
                MUX(0, "mux", parents, 0x0, 0, 1),
            };
            static const struct mtk_clk_desc desc = { .composite_clks = muxes };
            static const struct of_device_id match[] = { { .data = &desc } };
            static struct platform_driver drv = {
                .probe = mtk_clk_simple_probe,
            };
        ''',
        "persistent_mtk_mux_parent_names": r'''
            static const char * const mux_parents[] __initconst = { "p0", "p1" };
            static const u8 mux_parent_index[] __initconst = { 0, 1 };
            static const struct mtk_mux muxes[] = {
                GATE_CLR_SET_UPD_FLAGS_INDEXED(0, "mux", mux_parents,
                    mux_parent_index, 0x0, 0x4, 0x8, 0, 1, 2, 0xC, 1,
                    CLK_SET_RATE_PARENT, mtk_mux_gate_clr_set_upd_ops),
            };
            static const struct mtk_clk_desc desc = { .mux_clks = muxes };
            static const struct of_device_id match[] = { { .data = &desc } };
            static struct platform_driver drv = {
                .probe = mtk_clk_simple_probe,
                .remove = mtk_clk_simple_remove,
            };
        ''',
        "direct_composite_registration_reuse": r'''
            static const char * const parents[] __initconst = { "p0", "p1" };
            static const struct mtk_composite muxes[] = {
                MUX(0, "mux", parents, 0x0, 0, 1),
            };
            static int probe(struct platform_device *pdev)
            {
                return mtk_clk_register_composites(&pdev->dev, muxes, 1,
                    base, lock, clk_data);
            }
            static void remove(struct platform_device *pdev)
            {
                mtk_clk_unregister_composites(muxes, 1, clk_data);
            }
        ''',
        "direct_cpumux_registration_reuse": r'''
            static const char * const parents[] __initconst = { "p0", "p1" };
            static const struct mtk_composite muxes[] = {
                MUX(0, "cpu_mux", parents, 0x0, 0, 1),
            };
            static int probe(struct platform_device *pdev)
            {
                return mtk_clk_register_cpumuxes(&pdev->dev, node, muxes, 1,
                    clk_data);
            }
            static void remove(struct platform_device *pdev)
            {
                mtk_clk_unregister_cpumuxes(muxes, 1, clk_data);
            }
        ''',
        "direct_mux_registration_reuse": r'''
            static const char * const parents[] __initconst = { "p0", "p1" };
            static const u8 parent_index[] __initconst = { 0, 1 };
            static const struct mtk_mux muxes[] = {
                GATE_CLR_SET_UPD_FLAGS_INDEXED(0, "mux", parents,
                    parent_index, 0x0, 0x4, 0x8, 0, 1, 2, 0xC, 1,
                    CLK_SET_RATE_PARENT, mtk_mux_gate_clr_set_upd_ops),
            };
            static int probe(struct platform_device *pdev)
            {
                return mtk_clk_register_muxes(&pdev->dev, muxes, 1, node,
                    lock, clk_data);
            }
            static void remove(struct platform_device *pdev)
            {
                mtk_clk_unregister_muxes(muxes, 1, clk_data);
            }
        ''',
        "parent_names_are_not_flagged": r'''
            static const char * const parents[] __initconst = { "p0", "p1" };
            static const struct mtk_composite muxes[] = { };
            static const struct mtk_clk_desc desc = { .composite_clks = muxes };
            static const struct of_device_id match[] = { { .data = &desc } };
            static struct platform_driver drv = {
                .probe = mtk_clk_simple_probe,
                .remove = mtk_clk_simple_remove,
            };
        ''',
        "transient_composite_parent_names": r'''
            static const char * const parents[] __initconst = { "p0", "p1" };
            static const struct mtk_composite muxes[] __initconst = {
                MUX(0, "mux", parents, 0x0, 0, 1),
            };
        ''',
        "initonly_composite_table_does_not_extend_parent_lifetime": r'''
            static const char * const parents[] __initconst = { "p0", "p1" };
            static const struct mtk_composite muxes[] __initconst = {
                MUX(0, "mux", parents, 0x0, 0, 1),
            };
            static const struct mtk_clk_desc desc = { .composite_clks = muxes };
            static const struct of_device_id match[] = { { .data = &desc } };
            static struct platform_driver drv = {
                .probe = mtk_clk_simple_probe,
                .remove = mtk_clk_simple_remove,
            };
        ''',
        "descriptor_itself_is_not_init": r'''
            static const struct mtk_clk_desc desc = { };
            static const struct of_device_id match[] = { { .data = &desc } };
            static struct platform_driver drv = {
                .probe = mtk_clk_simple_probe,
                .remove = mtk_clk_simple_remove,
            };
        ''',
    }
    # Mirror the descriptor/parent-array topology found in clk-mt8516.c at
    # the PR #92 head: 28 topckgen parents plus 3 infracfg parents.
    mt8516_top_parents = (
        "uart0_parents ahb_infra_parents msdc0_parents uart1_parents "
        "msdc1_parents pmicspi_parents qaxi_aud26m_parents aud_intbus_parents "
        "nfi2x_pad_parents nfi1x_pad_parents usb_78m_parents spinor_parents "
        "msdc2_parents eth_parents aud1_parents aud2_parents "
        "aud_engen1_parents aud_engen2_parents i2c_parents aud_i2s0_m_parents "
        "pwm_parents spi_parents aud_spdifin_parents uart2_parents bsi_parents "
        "dbg_atclk_parents csw_nfiecc_parents nfiecc_parents"
    ).split()
    mt8516_infra_parents = (
        "ifr_mux1_parents ifr_eth_25m_parents ifr_i2c0_parents"
    ).split()
    mt8516_parent_arrays = mt8516_top_parents + mt8516_infra_parents
    mt8516_fixture = [
        f'static const char * const {name}[] __initconst = {{ "p0", "p1" }};'
        for name in mt8516_parent_arrays
    ]
    mt8516_fixture.extend([
        "static const struct mtk_composite top_muxes[] = {",
        *[
            f'MUX({index}, "mux{index}", {name}, 0x0, 0, 1),'
            for index, name in enumerate(mt8516_top_parents)
        ],
        "};",
        "static const struct mtk_composite ifr_muxes[] = {",
        *[
            f'MUX({index}, "ifr{index}", {name}, 0x0, 0, 1),'
            for index, name in enumerate(mt8516_infra_parents)
        ],
        "};",
        "static const struct mtk_clk_desc topck_desc = { .composite_clks = top_muxes };",
        "static const struct mtk_clk_desc infra_desc = { .composite_clks = ifr_muxes };",
        "static const struct of_device_id match[] = {",
        "{ .data = &topck_desc }, { .data = &infra_desc },",
        "};",
        "static struct platform_driver drv = {",
        ".probe = mtk_clk_simple_probe, .remove = mtk_clk_simple_remove,",
        "};",
    ])
    fixtures["mt8516_all_parent_name_arrays"] = "\n".join(mt8516_fixture)
    expected = {
        "cpumux_common_remove": {"cpu_muxes"},
        "mt8167_top_muxes_regression": {"top_muxes"},
        "mt8516_multiple_descriptor_regression": {
            "fixed_clks", "top_divs", "top_muxes", "ifr_muxes"
        },
        "fixed_factor_common_remove": {"divs"},
        "common_probe_without_remove_still_needs_descriptor": {"gates"},
        "platform_id_common_remove": {"divs"},
        "runtime_gate_retention": {"gates", "regs"},
        "reset_nested_array": {"rst_offsets"},
        "persistent_composite_parent_names": {"persistent_parents"},
        "persistent_cpumux_parent_names": {"cpu_parents"},
        "persistent_composite_parent_names_without_remove": {"parents"},
        "persistent_mtk_mux_parent_names": {
            "mux_parents", "mux_parent_index"
        },
        "direct_composite_registration_reuse": {"parents"},
        "direct_cpumux_registration_reuse": {"parents"},
        "direct_mux_registration_reuse": {"parents", "parent_index"},
        "parent_names_are_not_flagged": set(),
        "transient_composite_parent_names": set(),
        "initonly_composite_table_does_not_extend_parent_lifetime": {"muxes"},
        "descriptor_itself_is_not_init": set(),
        "mt8516_all_parent_name_arrays": set(mt8516_parent_arrays),
    }
    for name, source in fixtures.items():
        temp = Path(f"/tmp/{name}.c")
        temp.write_text(source)
        try:
            actual = {f.symbol for f in scan_file(temp, Path("/tmp"))}
        finally:
            temp.unlink(missing_ok=True)
        if actual != expected[name]:
            print(
                f"FAIL {name}: expected {sorted(expected[name])}, "
                f"got {sorted(actual)}",
                file=sys.stderr,
            )
            return 1
        print(f"PASS {name}")
    return 0


def main(argv: Iterable[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "root",
        nargs="?",
        type=Path,
        default=Path("."),
        help="Linux source tree (default: current directory)",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="emit findings as JSON instead of human-readable text",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="run built-in synthetic parser tests",
    )
    args = parser.parse_args(argv)

    if args.self_test:
        return run_self_tests()

    root = args.root.resolve()
    source_dir = root / TARGET_DIR
    if not source_dir.is_dir():
        parser.error(f"{source_dir} is not a directory")

    findings: list[Finding] = []
    for path in sorted(source_dir.glob("*.c")):
        findings.extend(scan_file(path, root))

    findings.sort(key=lambda item: (item.path, item.line, item.symbol))

    if args.json:
        print(json.dumps([asdict(item) for item in findings], indent=2))
    elif not findings:
        print("No init-section lifetime candidates found.")
    else:
        for item in findings:
            print(
                f"{item.confidence}: {item.path}:{item.line}: "
                f"{item.symbol} ({item.ctype}, {item.annotation})"
            )
            print(f"    {item.reason}")
        print(f"\n{len(findings)} candidate(s) found.")
        print("Review each candidate; this is a source-pattern checker, not proof.")

    return 1 if findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
