import json
import subprocess
import sys
from pathlib import Path


def test_alert_ids_are_stable_across_python_processes(tmp_path):
    project_root = Path.cwd()
    fixture = project_root / "tests" / "fixtures" / "synthetic_cowrie.jsonl"

    script = """
import json
import sqlite3
import sys
from detection.parser import parse_file, ParseStatus
from detection.storage import process_and_store

fixture, database = sys.argv[1], sys.argv[2]

events = [
    result.event
    for result in parse_file(fixture)
    if result.status == ParseStatus.OK and result.event is not None
]

process_and_store(events, database)

with sqlite3.connect(database) as connection:
    ids = [
        row[0]
        for row in connection.execute(
            "SELECT alert_id FROM alerts ORDER BY alert_id"
        )
    ]

print(json.dumps(ids))
"""

    alert_ids = []

    for index in range(2):
        database = tmp_path / f"process_{index}.sqlite3"

        result = subprocess.run(
            [
                sys.executable,
                "-c",
                script,
                str(fixture),
                str(database),
            ],
            cwd=project_root,
            capture_output=True,
            text=True,
            check=True,
        )

        alert_ids.append(json.loads(result.stdout.strip()))

    assert alert_ids[0]
    assert alert_ids[0] == alert_ids[1]
