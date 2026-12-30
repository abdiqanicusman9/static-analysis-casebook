"""Packs a harmless program with the real UPX and compares what petriage sees.

Needs i686-w64-mingw32-gcc and upx. Nothing that is built here gets started.
"""
import json
import pathlib
import shutil
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "case-1-trojan"))
import petriage
import yara

with tempfile.TemporaryDirectory() as tmp:
    tmp = pathlib.Path(tmp)
    plain, packed, back = tmp / "plain.exe", tmp / "packed.exe", tmp / "back.exe"
    subprocess.run(["i686-w64-mingw32-gcc", "-s", "-o", plain, HERE / "harmless.c", "-lwininet", "-ladvapi32"], check=True)
    shutil.copy(plain, packed)
    subprocess.run(["upx", "-q", packed], check=True, stdout=subprocess.DEVNULL)
    subprocess.run(["upx", "-q", "-d", "-o", back, packed], check=True, stdout=subprocess.DEVNULL)
    rules = yara.compile(filepath=str(HERE.parent / "case-1-trojan" / "rules" / "sample_01_02.yar"))
    yara_hits = {f.stem: [m.rule for m in rules.match(data=f.read_bytes())] for f in (plain, packed, back)}
    seen = {f.stem: petriage.triage(f.read_bytes()) for f in (plain, packed, back)}

rows = {}
for name, r in seen.items():
    notable = sorted(i["name"] for i in r["imports"] if "allows" in i)
    rows[name] = dict(size=r["size"], packed=r["packed"], reasons=r["packing"],
                      packer_imports=[i["name"] for i in r["packer_imports"]],
                      program_imports=len(r["imports"]), notable=notable, yara=yara_hits[name])
print(json.dumps(rows, indent=2))
if len(sys.argv) > 1:
    pathlib.Path(sys.argv[1]).write_text(json.dumps(rows, indent=2) + "\n", encoding="utf-8")

assert not rows["plain"]["packed"] and rows["packed"]["packed"] and not rows["back"]["packed"]
assert rows["packed"]["program_imports"] < rows["plain"]["program_imports"]
assert rows["back"]["notable"] == rows["plain"]["notable"]
# the hunting rule may find any packed program that can do this, the rules for the sample may not
assert [rows[n]["yara"] for n in ("plain", "packed", "back")] == [[], ["UPX_Packed_Service_With_Internet"], []]
