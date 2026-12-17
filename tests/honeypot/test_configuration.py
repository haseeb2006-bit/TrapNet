import configparser
import json
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]


def test_rendered_compose_is_local_only_and_persists_state():
    if not shutil.which("docker"):
        pytest.skip("Docker CLI is required to render the Compose configuration")
    result = subprocess.run(
        ["docker", "compose", "config", "--format", "json"],
        cwd=ROOT, capture_output=True, text=True, check=True, timeout=15,
    )
    config = json.loads(result.stdout)
    assert set(config["services"]) == {"cowrie"}
    cowrie = config["services"]["cowrie"]
    assert cowrie["image"] == "trapnet-cowrie:3.1.12"
    assert Path(cowrie["build"]["context"]) == ROOT / "honeypot"
    assert cowrie["pull_policy"] == "build"
    assert cowrie["network_mode"] == "none"
    assert not cowrie.get("ports")
    assert not cowrie.get("privileged", False)
    assert cowrie["user"] == "999:999"
    assert cowrie["cap_drop"] == ["ALL"]
    assert cowrie["security_opt"] == ["no-new-privileges:true"]
    assert cowrie["read_only"] is True
    mounts = {mount["target"]: mount for mount in cowrie["volumes"]}
    assert set(mounts) == {"/cowrie/cowrie-git/var"}
    state = mounts["/cowrie/cowrie-git/var"]
    assert state["type"] == "volume"
    assert state["source"] in config["volumes"]


def test_cowrie_image_pins_upstream_and_packages_configuration():
    dockerfile = (ROOT / "honeypot" / "Dockerfile").read_text(encoding="utf-8")
    assert dockerfile.startswith(
        "FROM cowrie/cowrie:3.1.12@sha256:"
        "c1eb55a0c1786fb7e29dad77b51974c50ddc8363c6fbcc876cdcfbd79bedf284\n"
    )
    assert "COPY cowrie.cfg /cowrie/cowrie-git/cowrie.cfg" in dockerfile.splitlines()


def test_cowrie_enables_only_loopback_ssh_and_writes_json():
    config = configparser.ConfigParser()
    config.read(ROOT / "honeypot" / "cowrie.cfg", encoding="utf-8")
    assert config.getboolean("ssh", "enabled")
    assert config["ssh"]["listen_endpoints"] == "tcp:2222:interface=127.0.0.1"
    assert not config.getboolean("ssh", "forwarding")
    assert not config.getboolean("ssh", "sftp_enabled")
    assert config.getint("shell", "scp_max_files_per_session") == 0
    assert not config.getboolean("telnet", "enabled")
    assert not config.getboolean("honeypot", "ttylog")
    assert config["honeypot"]["backend"] == "shell"
    assert config.getboolean("output_jsonlog", "enabled")
    assert config["output_jsonlog"]["logfile"] == "/cowrie/cowrie-git/var/log/cowrie/cowrie.json"
