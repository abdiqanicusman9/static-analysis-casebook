"""Builds a harmless stand-in for sample_01-02.exe, in memory only.

It has the same layout, import table and strings as the real file, at the
places my screenshots show. It has no program code, so there is nothing to run.
"""
import datetime
import json
import pathlib
import struct

CASE = pathlib.Path(__file__).resolve().parent.parent / "case-1-trojan"
STAMP = "%Y-%m-%d %H:%M:%S"
EVIDENCE = json.loads((CASE / "evidence.json").read_text(encoding="utf-8"))


def import_table(rva, imports):
    """Lays the table out the way UPX does: addresses, library names, function names."""
    libs = {}
    for dll, name, _ in imports:
        libs.setdefault(dll, []).append(name)
    tables = rva + 20 * (len(libs) + 1)
    names_at = tables + sum(4 * (len(f) + 1) for f in libs.values())
    dll_text = b"".join(d.encode() + b"\0" for d in libs)
    place = names_at + len(dll_text) - 1        # the first hint starts on the last zero
    func_text, where = b"", {}
    for funcs in libs.values():
        for f in funcs:
            where[f] = place + len(func_text)
            func_text += b"\0\0" + f.encode()
            func_text += b"\0" * (len(func_text) % 2)
    head = thunks = b""
    dll_at, table_at = names_at, tables
    for dll, funcs in libs.items():
        head += struct.pack("<IIIII", 0, 0, 0, dll_at, table_at)
        thunks += b"".join(struct.pack("<I", where[f]) for f in funcs) + bytes(4)
        dll_at += len(dll) + 1
        table_at += 4 * (len(funcs) + 1)
    return head + bytes(20) + thunks + dll_text[:-1] + func_text + b"\0", where


def build(section_names=("UPX0", "UPX1", "UPX2"), with_strings=True):
    data = bytearray(EVIDENCE["size"])
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0xD8)
    data[0xD8:0xDC] = b"PE\0\0"
    built = datetime.datetime.strptime(EVIDENCE["compiler_stamp"], STAMP).replace(tzinfo=datetime.timezone.utc)
    struct.pack_into("<HHIIIHH", data, 0xDC, 0x14C, 3, int(built.timestamp()), 0, 0, 0xE0, 0x10F)
    opt = 0xF0
    struct.pack_into("<H", data, opt, 0x10B)
    struct.pack_into("<I", data, opt + 16, int(EVIDENCE["entry_point"], 16))
    struct.pack_into("<III", data, opt + 28, 0x400000, 0x1000, 0x200)
    struct.pack_into("<H", data, opt + 68, 3)
    struct.pack_into("<I", data, opt + 92, 16)
    table, _ = import_table(0x6000, EVIDENCE["imports"])
    struct.pack_into("<II", data, opt + 96 + 8, 0x6000, len(table))
    layout = [(0x4000, 0x1000, 0, 0x400, 0xE0000080), (0x1000, 0x5000, 0x600, 0x400, 0xE0000040),
              (0x1000, 0x6000, 0x200, 0xA00, 0xC0000040)]
    for i, (name, (vsize, va, rsize, raw, flags)) in enumerate(zip(section_names, layout)):
        at = opt + 0xE0 + 40 * i
        data[at:at + 8] = name.encode().ljust(8, b"\0")
        struct.pack_into("<IIII", data, at + 8, vsize, va, rsize, raw)
        struct.pack_into("<I", data, at + 36, flags)
    if with_strings:
        for offset, text in EVIDENCE["strings"].items():
            at = int(offset, 16)
            data[at:at + len(text)] = text.encode()
    data[0xA00:0xA00 + len(table)] = table
    return bytes(data)
