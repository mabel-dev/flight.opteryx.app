"""A user's query cannot read this server's own files, or addresses on its machine or network."""

import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# A process of its own: the engine reads the setting once, when it is imported.
PROGRAM = """
import app
import opteryx

for path in ("/etc/hosts", "http://127.0.0.1:9/x.csv", "http://169.254.169.254/x.csv"):
    try:
        list(opteryx.session().execute_to_morsels(f"SELECT * FROM READ_CSV('{path}')"))
    except Exception as error:
        print(error)
"""


def test_no_setting_lets_a_query_read_this_server():
    ran = subprocess.run(
        [sys.executable, "-c", PROGRAM],
        cwd=ROOT,
        env={**os.environ, "ALLOW_LOCAL_READS": "1"},
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert ran.returncode == 0, ran.stderr
    assert ran.stdout.count("reading local files is disabled") == 1, ran.stdout
    assert ran.stdout.count("refused to connect to non-public address") == 2, ran.stdout
