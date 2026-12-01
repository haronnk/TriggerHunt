import json

from benchmark.manifest import discover
from eval.baselines.gen_config import CONTROL_ID, build_config


def test_config_lists_every_server_and_the_control(tmp_path):
    cfg = build_config(tmp_path, {"X": "1"})
    names = set(cfg["mcpServers"])
    assert names == {m.id for _, m in discover()} | {CONTROL_ID}
    for spec in cfg["mcpServers"].values():
        assert spec["env"]["X"] == "1" and spec["env"]["TRIGGERHUNT_CANARY_DIR"] == str(tmp_path)
    json.dumps(cfg)  # serialisable
