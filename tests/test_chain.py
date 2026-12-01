import json

import pytest

from recorder.chain import GENESIS, ChainWriter, sha256_hex, verify


def _write(path, n=4):
    w = ChainWriter(path)
    for i in range(n):
        w.append({"step": i, "msg": f"event {i}", "unicode": "​\U000e0041"})
    return w


def test_roundtrip_and_resume(tmp_path):
    path = tmp_path / "log.jsonl"
    w = _write(path)
    res = verify(path)
    assert res.ok and res.records == 4 and res.head == w.head

    w2 = ChainWriter(path)  # resume appends after the existing head
    w2.append({"step": 4})
    assert verify(path).ok and verify(path).records == 5


def test_first_record_links_to_genesis(tmp_path):
    path = tmp_path / "log.jsonl"
    _write(path, 1)
    assert json.loads(path.read_text())["prev"] == GENESIS


@pytest.mark.parametrize("attack", ["edit", "delete", "swap", "rehash_one"])
def test_tampering_is_detected(tmp_path, attack):
    path = tmp_path / "log.jsonl"
    _write(path)
    lines = path.read_text().splitlines()
    recs = [json.loads(line) for line in lines]
    if attack == "edit":
        recs[1]["msg"] = "forged"
    elif attack == "delete":
        del recs[1]
    elif attack == "swap":
        recs[1], recs[2] = recs[2], recs[1]
    elif attack == "rehash_one":  # attacker fixes the edited record's own hash, but not the chain
        recs[1]["msg"] = "forged"
        body = {k: v for k, v in recs[1].items() if k != "hash"}
        recs[1]["hash"] = sha256_hex(body)
    path.write_text("\n".join(json.dumps(r) for r in recs) + "\n")
    assert not verify(path).ok


def test_reserved_fields(tmp_path):
    with pytest.raises(ValueError):
        ChainWriter(tmp_path / "x.jsonl").append({"hash": "x"})
