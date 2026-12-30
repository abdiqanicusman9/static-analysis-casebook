"""Look at a Windows program without running it, and say what stands out.

    python petriage.py suspicious.exe
    python petriage.py suspicious.exe --json

Only reads bytes. Needs Python 3.10 or newer and nothing else.
"""
import argparse
import collections
import datetime
import hashlib
import json
import math
import re
import struct
import sys

try:                        # comes with pefile and knows the names behind numbered imports
    from ordlookup import ordLookup
except ImportError:
    ordLookup = None

EXEC, WRITE = 0x20000000, 0x80000000

# What UPX puts in the import table for its own unpacking code. These say
# nothing about the program inside.
UPX_STUB = {"LoadLibraryA", "GetProcAddress", "VirtualProtect", "VirtualAlloc",
            "VirtualFree", "ExitProcess"}

# Function -> (what it allows, MITRE ATT&CK technique)
NOTABLE = {
    "CreateService": ("install a Windows service", "T1543.003"),
    "StartServiceCtrlDispatcher": ("run as a Windows service", "T1543.003"),
    "RegSetValueEx": ("write to the registry", "T1112"),
    "InternetOpen": ("talk to web servers", "T1071.001"),
    "InternetOpenUrl": ("open a web address", "T1071.001"),
    "HttpSendRequest": ("send web requests", "T1071.001"),
    "URLDownloadToFile": ("download a file", "T1105"),
    "CreateRemoteThread": ("run code in another program", "T1055"),
    "WriteProcessMemory": ("write into another program", "T1055"),
    "VirtualAllocEx": ("reserve memory in another program", "T1055"),
    "SetWindowsHookEx": ("watch keyboard or mouse", "T1056.001"),
    "GetAsyncKeyState": ("read the keyboard", "T1056.001"),
    "IsDebuggerPresent": ("notice a debugger", "T1622"),
    "VirtualProtect": ("make memory executable", "T1027.002"),
    "VirtualAlloc": ("reserve memory for code", "T1027.002"),
}


class NotAProgram(ValueError):
    pass


def entropy(data):
    if not data:
        return 0.0
    counts = collections.Counter(data).values()
    return -sum(c / len(data) * math.log2(c / len(data)) for c in counts)


def text_at(data, offset, limit=512):
    if offset is None or offset < 0 or offset >= len(data):
        return ""
    end = data.find(b"\0", offset, offset + limit)
    return data[offset:end if end != -1 else offset + limit].decode("latin-1")


def strings(data, shortest=6):
    found = [(m.start(), m.group().decode()) for m in
             re.finditer(rb"[\x20-\x7e]{%d,}" % shortest, data)]
    wide = [(m.start(), m.group().decode("utf-16-le")) for m in
            re.finditer(rb"(?:[\x20-\x7e]\x00){%d,}" % shortest, data)]
    return sorted(found + wide)


class Program:
    def __init__(self, data):
        self.data = data
        try:
            self._headers()
        except struct.error as err:
            raise NotAProgram("the file ends in the middle of its headers") from err
        self.imports = self._imports()

    def _u(self, fmt, offset):
        return struct.unpack_from("<" + fmt, self.data, offset)

    def _headers(self):
        if self.data[:2] != b"MZ":
            raise NotAProgram("no MZ header")
        pe = self._u("I", 0x3C)[0]
        if self.data[pe:pe + 4] != b"PE\0\0":
            raise NotAProgram("no PE header")
        self.machine, count, self.stamp, _, _, opt_size, self.flags = self._u("HHIIIHH", pe + 4)
        opt = pe + 24
        magic = self._u("H", opt)[0]
        if magic not in (0x10B, 0x20B):
            raise NotAProgram("unknown optional header")
        self.is64 = magic == 0x20B
        self.entry = self._u("I", opt + 16)[0]
        self.subsystem = self._u("H", opt + 68)[0]
        dirs = opt + (112 if self.is64 else 96)
        n_dirs = self._u("I", dirs - 4)[0]
        self.dirs = [self._u("II", dirs + 8 * i) for i in range(min(n_dirs, 16))]
        self.sections = []
        for i in range(count):
            at = opt + opt_size + 40 * i
            name = self.data[at:at + 8].rstrip(b"\0").decode("latin-1")
            vsize, va, rsize, raw = self._u("IIII", at + 8)
            flags = self._u("I", at + 36)[0]
            self.sections.append(dict(
                name=name, va=va, vsize=vsize, raw=raw, rsize=rsize,
                writable=bool(flags & WRITE), executable=bool(flags & EXEC),
                entropy=round(entropy(self.data[raw:raw + rsize]), 2) if rsize else 0.0))

    def section_of(self, rva):
        for s in self.sections:
            if s["va"] <= rva < s["va"] + max(s["vsize"], s["rsize"]):
                return s
        return None

    def offset(self, rva):
        s = self.section_of(rva)
        if s is None:
            return rva if rva < min((x["va"] for x in self.sections), default=0) else None
        inside = rva - s["va"]
        # Windows rounds the place in the file down to 512 bytes
        return (s["raw"] & ~0x1FF) + inside if inside < s["rsize"] else None

    def _imports(self):
        found = []
        if len(self.dirs) < 2 or not self.dirs[1][0]:
            return found
        at = self.offset(self.dirs[1][0])
        size, fmt, by_number = (8, "Q", 1 << 63) if self.is64 else (4, "I", 1 << 31)
        for _ in range(4096):
            if at is None or at + 20 > len(self.data):
                break
            names, _, _, dll, table = self._u("IIIII", at)
            if not dll and not table:
                break
            library = text_at(self.data, self.offset(dll))
            thunk = self.offset(names or table)
            while thunk is not None and thunk + size <= len(self.data):
                value = self._u(fmt, thunk)[0]
                if not value:
                    break
                if value & by_number:
                    found.append((library, None, value & 0xFFFF))
                else:
                    where = self.offset(value & 0x7FFFFFFF)
                    found.append((library, text_at(self.data, where + 2) if where is not None else "", None))
                thunk += size
            at += 20
        return found

    def imphash(self):
        """The usual import hash, the one VirusTotal and PEStudio show.

        A few libraries are imported by number, and the hash wants names. Without
        pefile installed those stay ordN, and the value differs from other tools.
        """
        parts = []
        for dll, name, number in self.imports:
            stem, _, end = dll.lower().rpartition(".")
            stem = stem if end in ("dll", "ocx", "sys") else dll.lower()
            if not name and ordLookup:
                name = ordLookup(dll.lower().encode(), number, make_name=True).decode()
            parts.append(f"{stem}.{(name or f'ord{number}').lower()}")
        return hashlib.md5(",".join(parts).encode()).hexdigest() if parts else None


def packing(p):
    """Reasons to think the real program is hidden inside this one."""
    why = []
    entry = p.section_of(p.entry)
    upx = [s["name"] for s in p.sections if s["name"].startswith("UPX")]
    if upx:
        why.append("sections are called " + ", ".join(upx))
    for s in p.sections:
        if s["executable"] and s["writable"] and not s["rsize"] and s["vsize"]:
            why.append(f"{s['name']} is empty in the file but gets {s['vsize']:,} bytes of "
                       "memory that can be written and run")
    if entry and entry["executable"] and entry["writable"]:
        why.append(f"the program starts in {entry['name']}, which it can also overwrite")
    if entry and entry["entropy"] > 7.2:
        why.append(f"{entry['name']} looks compressed or encrypted (entropy {entry['entropy']})")
    names = {n for _, n, _ in p.imports}
    if len(p.imports) < 15 and {"LoadLibraryA", "GetProcAddress"} <= names:
        why.append(f"only {len(p.imports)} imports, and two of them are for finding more later")
    return why


def base(name):
    return name[:-1] if name and name[-1] in "AW" and name[:-1] in NOTABLE else name


def triage(data):
    p = Program(data)
    why = packing(p)
    packed = len(why) >= 2
    upx = packed and any(s["name"].startswith("UPX") for s in p.sections)
    stub, rest = [], []
    for dll, name, number in p.imports:
        entry = dict(library=dll, name=name or f"#{number}")
        note = NOTABLE.get(base(name))
        if note:
            entry["allows"], entry["attack"] = note
        in_stub = upx and dll.lower() == "kernel32.dll" and name in UPX_STUB
        (stub if in_stub else rest).append(entry)
    return dict(
        size=len(data),
        md5=hashlib.md5(data).hexdigest(),
        sha256=hashlib.sha256(data).hexdigest(),
        imphash=p.imphash(),
        kind=("64" if p.is64 else "32") + "-bit " + ("DLL" if p.flags & 0x2000 else "program"),
        built=datetime.datetime.fromtimestamp(p.stamp, datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        entry=p.entry,
        sections=p.sections,
        packed=packed,
        packing=why,
        packer_imports=stub,
        imports=rest,
        web=[dict(offset=o, text=s) for o, s in strings(data) if re.search(r"https?:|www\.", s, re.I)][:20],
    )


def show(r):
    out = [f"{r['kind']}, {r['size']:,} bytes, built {r['built']} (this date can be faked)",
           f"  sha256   {r['sha256']}", f"  md5      {r['md5']}", f"  imphash  {r['imphash']}", "",
           "PACKED: what you see here is mostly the wrapping" if r["packed"] else "Not packed, as far as this shows"]
    out += ["  - " + w for w in r["packing"]]
    if r["packer_imports"]:
        out += ["", "Imports that belong to the packer, not to the program:",
                "  " + ", ".join(i["name"] for i in r["packer_imports"])]
    noted = [i for i in r["imports"] if "allows" in i]
    out += ["", f"Imports of the program: {len(r['imports'])}, {len(noted)} worth a look"]
    out += [f"  {i['name']:<28}{i['allows']}  ({i['attack']})" for i in noted]
    if r["packed"]:
        out.append("  A packed file shows only a few of its imports. Unpack it before judging it.")
    if r["web"]:
        out += ["", "Web addresses in the file:"] + [f"  0x{w['offset']:08X}  {w['text'][:90]}" for w in r["web"]]
    return "\n".join(out)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("file")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    with open(a.file, "rb") as f:
        data = f.read()
    try:
        r = triage(data)
    except NotAProgram as err:
        sys.exit(f"{a.file}: not a Windows program ({err})")
    print(json.dumps(r, indent=2) if a.json else show(r))


if __name__ == "__main__":
    main()
