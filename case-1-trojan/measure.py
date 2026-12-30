"""Runs petriage over normal programs and counts mistakes.

    python measure.py C:\\Windows\\System32 --limit 600

Compares the import hash with pefile's, and counts programs wrongly called packed
or hit by the YARA rules.
"""
import argparse
import concurrent.futures as cf
import json
import pathlib
import random

import petriage

RULES = pathlib.Path(__file__).resolve().parent / "rules" / "sample_01_02.yar"


def one(path):
    import pefile
    import yara
    try:
        data = pathlib.Path(path).read_bytes()
        r = petriage.triage(data)
    except (OSError, petriage.NotAProgram) as err:
        return dict(skipped=type(err).__name__)
    pe = pefile.PE(data=data, fast_load=True)
    pe.parse_data_directories(directories=[1])
    hits = [m.rule for m in yara.compile(filepath=str(RULES)).match(data=data)]
    return dict(name=pathlib.Path(path).name, packed=r["packed"], why=r["packing"], hits=hits,
                same=(pe.get_imphash() or None) == r["imphash"], imports=len(r["imports"]))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("folder")
    ap.add_argument("--limit", type=int, default=600)
    ap.add_argument("--out")
    a = ap.parse_args()
    files = sorted(str(p) for p in pathlib.Path(a.folder).glob("*.exe"))
    random.Random(1).shuffle(files)
    with cf.ProcessPoolExecutor(max_workers=6) as pool:
        rows = list(pool.map(one, files[:a.limit], chunksize=16))
    read = [r for r in rows if "name" in r]
    result = dict(programs=len(read), skipped=len(rows) - len(read),
                  called_packed=[dict(name=r["name"], why=r["why"]) for r in read if r["packed"]],
                  imports_read=sum(r["imports"] for r in read),
                  imphash_same=sum(r["same"] for r in read),
                  imphash_differs=[r["name"] for r in read if not r["same"]],
                  yara_hits=[dict(name=r["name"], rules=r["hits"]) for r in read if r["hits"]])
    print(json.dumps(result, indent=2))
    if a.out:
        pathlib.Path(a.out).write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
