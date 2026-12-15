#!/usr/bin/env python3
"""Static routine scan: every subroutine entry reachable from the ROM's vectors.

Walks 65816 code from the reset, NMI, IRQ, BRK and COP vectors, following
direct branches, jumps and calls, and tracks the M and X widths along each
path (REP / SEP). Writes:

  recomp/routines.json  every entry, with the widths and callers seen
  recomp/routines.toml  one [[func]] per entry, named unknown_<bank>_<addr>

Indirect jumps and calls cannot be followed statically; they are listed under
"unresolved" for review.
"""
import argparse
import collections
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "snesrecomp" / "recompiler"))
from snes65816 import (  # noqa: E402
    decode_insn, detect_rom_mapping, rom_offset, set_rom_mapping,
    INDIR, INDIR_X, INDIR_L, LONG,
)

VECTORS = {
    "COP_native": 0xFFE4, "BRK_native": 0xFFE6, "NMI_native": 0xFFEA,
    "IRQ_native": 0xFFEE, "NMI_emu": 0xFFFA, "RESET": 0xFFFC, "IRQ_emu": 0xFFFE,
}
BRANCHES = {"BRA", "BRL", "BCC", "BCS", "BEQ", "BNE", "BMI", "BPL", "BVC", "BVS"}
UNCONDITIONAL = {"BRA", "BRL", "JMP", "JML"}
RETURNS = {"RTS", "RTL", "RTI", "STP", "BRK", "COP"}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("rom")
    ap.add_argument("--out-dir", default=str(ROOT / "recomp"))
    args = ap.parse_args()

    rom = pathlib.Path(args.rom).read_bytes()
    if len(rom) % 0x10000 == 512:
        rom = rom[512:]
    mapping = detect_rom_mapping(rom)
    set_rom_mapping(mapping)

    def read16(bank, addr):
        o = rom_offset(bank, addr)
        return rom[o] | (rom[o + 1] << 8)

    def table_targets(bank, base, limit=64):
        """Pointers of a jump table at `base` in `bank`: read 16-bit words while
        each is a code address in this bank (stops at the first that is not)."""
        out = []
        for i in range(limit):
            a = (base + 2 * i) & 0xFFFF
            try:
                t = read16(bank, a)
            except Exception:
                break
            if t < 0x8000:
                break
            try:
                rom_offset(bank, t)
            except Exception:
                break
            out.append(t)
        return out

    entries = {}      # (bank, addr) -> {"widths", "via", "callers"}
    unresolved = []   # (site, mnemonic, kind)
    decode_errors = []
    queue = collections.deque()
    seen = set()

    def add_entry(bank, addr, m, x, via, caller):
        e = entries.setdefault((bank, addr), {"widths": set(), "wcount": collections.Counter(), "via": set(), "callers": set()})
        e["widths"].add(f"M{m}X{x}")
        e["wcount"][(m, x)] += 1
        e["via"].add(via)
        if caller is not None:
            e["callers"].add(caller)

    for name, vec in VECTORS.items():
        target = read16(0x00, vec)
        if target:
            add_entry(0x00, target, 1, 1, f"vector:{name}", None)
            queue.append((0x00, target, 1, 1))

    while queue:
        bank, pc, m, x = queue.popleft()
        if (bank, pc, m, x) in seen:
            continue
        seen.add((bank, pc, m, x))
        while True:
            here = (bank << 16) | pc
            try:
                o = rom_offset(bank, pc)
            except Exception:
                decode_errors.append((here, "offset"))
                break
            insn = decode_insn(rom, o, pc, bank, m, x)
            if insn is None:
                decode_errors.append((here, "decode"))
                break
            mn = insn.mnem

            if mn == "REP":
                m = 0 if insn.operand & 0x20 else m
                x = 0 if insn.operand & 0x10 else x
            elif mn == "SEP":
                m = 1 if insn.operand & 0x20 else m
                x = 1 if insn.operand & 0x10 else x

            if mn in ("JSR", "JSL"):
                if insn.mode in (INDIR_X,):
                    unresolved.append((here, mn, "indirect call"))
                    for t in table_targets(bank, insn.operand):
                        add_entry(bank, t, m, x, "table:" + mn.lower(), here)
                        queue.append((bank, t, m, x))
                else:
                    tgt_bank = (insn.operand >> 16) & 0xFF if mn == "JSL" else bank
                    tgt = insn.operand & 0xFFFF
                    add_entry(tgt_bank, tgt, m, x, mn.lower(), here)
                    queue.append((tgt_bank, tgt, m, x))
            elif mn in ("JMP", "JML"):
                if insn.mode in (INDIR, INDIR_X, INDIR_L):
                    unresolved.append((here, mn, "indirect jump"))
                    for t in table_targets(bank, insn.operand):
                        add_entry(bank, t, m, x, "table:" + mn.lower(), here)
                        queue.append((bank, t, m, x))
                    break
                if insn.mode == LONG:
                    queue.append(((insn.operand >> 16) & 0xFF, insn.operand & 0xFFFF, m, x))
                else:
                    queue.append((bank, insn.operand & 0xFFFF, m, x))
                break
            elif mn in BRANCHES:
                queue.append((bank, insn.operand & 0xFFFF, m, x))
                if mn in UNCONDITIONAL:
                    break
            elif mn in RETURNS:
                break

            pc = (pc + insn.length) & 0xFFFF
            if pc == 0:
                break

    routines = sorted(entries.items())
    out = {
        "rom_mapping": mapping,
        "entry_count": len(routines),
        "unresolved_count": len(unresolved),
        "decode_error_count": len(decode_errors),
        "entries": [
            {"bank": f"{b:02X}", "addr": f"{a:04X}", "widths": sorted(e["widths"]),
             "entry_m": e["wcount"].most_common(1)[0][0][0], "entry_x": e["wcount"].most_common(1)[0][0][1],
             "via": sorted(e["via"]),
             "callers": sorted(f"{c >> 16:02X}:{c & 0xFFFF:04X}" for c in e["callers"])}
            for (b, a), e in routines
        ],
        "unresolved": [{"site": f"{s >> 16:02X}:{s & 0xFFFF:04X}", "op": mn, "kind": k}
                       for s, mn, k in unresolved],
        "decode_errors": [{"site": f"{s >> 16:02X}:{s & 0xFFFF:04X}", "kind": k}
                          for s, k in decode_errors],
    }
    out_dir = pathlib.Path(args.out_dir)
    (out_dir / "routines.json").write_text(json.dumps(out, indent=1) + "\n")

    lines = ["# Generated by tools/scan_routines.py. One [[func]] per routine entry.", ""]
    for (b, a), _ in routines:
        lines += ["[[func]]", f'name = "unknown_{b:02X}_{a:04X}"', f'addr = "{a:04X}"',
                  f"bank = 0x{b:02X}", "emit = false", ""]
    (out_dir / "routines.toml").write_text("\n".join(lines))

    print(f"mapping={mapping} entries={len(routines)} unresolved={len(unresolved)} "
          f"decode_errors={len(decode_errors)}")


if __name__ == "__main__":
    main()
