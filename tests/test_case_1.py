import pathlib
import sys

import pytest

sys.path[:0] = [str(pathlib.Path(__file__).parent), str(pathlib.Path(__file__).resolve().parent.parent / "case-1-trojan")]
import petriage
import replica

RULES = replica.CASE / "rules"
E = replica.EVIDENCE


def test_nine_recorded_imports_give_the_recorded_imphash():
    assert petriage.triage(replica.build())["imphash"] == E["imphash"]


def test_function_names_sit_where_pestudio_showed_them():
    _, where = replica.import_table(0x6000, E["imports"])
    assert {n: hex(a) for n, a in where.items()} == {n: a.lower() for _, n, a in E["imports"]}


def test_replica_is_seen_as_packed_and_stub_is_separated():
    r = petriage.triage(replica.build())
    assert r["packed"] and len(r["packing"]) >= 4
    assert {i["name"] for i in r["packer_imports"]} == petriage.UPX_STUB
    assert [i["name"] for i in r["imports"]] == ["CreateServiceA", "exit", "InternetOpenA"]
    assert r["built"] == "2011-01-19 16:10:41 UTC"


def test_renamed_sections_do_not_hide_the_packing():
    r = petriage.triage(replica.build(section_names=("a", "b", "c")))
    assert r["packed"]


@pytest.mark.parametrize("bad", [b"", b"MZ", b"hello" * 100, b"MZ" + bytes(58) + b"\xff\xff\xff\x7f"])
def test_other_files_are_refused(bad):
    with pytest.raises(petriage.NotAProgram):
        petriage.triage(bad)


def test_cut_off_files_never_crash():
    whole = replica.build()
    for n in range(0, len(whole), 7):
        try:
            petriage.triage(whole[:n])
        except petriage.NotAProgram:
            pass


def test_same_answer_as_pefile():
    pefile = pytest.importorskip("pefile")
    data = replica.build()
    assert pefile.PE(data=data).get_imphash() == petriage.triage(data)["imphash"]


def test_yara_rules():
    yara = pytest.importorskip("yara")
    rules = yara.compile(filepath=str(RULES / "sample_01_02.yar"))
    hits = lambda data: {m.rule for m in rules.match(data=data)}
    whole = replica.build()
    assert hits(whole) == {"Sample_01_02_Packed", "UPX_Packed_Service_With_Internet"}
    # the import hash alone is enough
    assert "Sample_01_02_Packed" in hits(replica.build(with_strings=False))
    # after unpacking the pieces become one address
    unpacked = replica.build(section_names=(".text", ".rdata", ".data"), with_strings=False)
    unpacked += b"MalService\0http://www.malwareanalysisbook.com\0"
    assert "Sample_01_02_Unpacked" in hits(unpacked)
    assert not hits(b"MalService http://www.malwareanalysisbook.com")   # a text file about it


def test_sigma_rule():
    pytest.importorskip("sigma")
    from sigma.rule import SigmaRule
    rule = SigmaRule.from_yaml((RULES / "malservice_installed.yml").read_text(encoding="utf-8"))
    assert not rule.errors and rule.title
