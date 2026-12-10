# TODO: rewrite every comment in this file in my own words. Claude wrote them as study notes.
#
# What this file tests: the allow-list.
#   A rows: matching. The right identity (exact ARN) is suppressed, and nothing else is.
#   L rows: loading. A missing or broken allow-list FILE gives a WARN on stderr, no crash,
#           and an empty allow-list (nothing suppressed, so everything alerts).
# How: each row writes one fake log file and one allow-list file into a temp folder, points
# the script at that allow-list with the ALLOWED_ARNS_FILE env var, runs it, and checks the output.

import json        # builds fake log and allow-list files
import os          # os.environ: copy the current env vars and add ALLOWED_ARNS_FILE
import subprocess  # runs code_detect.py as a separate program
import sys         # sys.executable = the Python that's running pytest
from pathlib import Path

import pytest      # parametrize: run the test function once per row of CASES

# The script under test: tests/ -> project root -> code_detect.py
SCRIPT = Path(__file__).parent.parent / "code_detect.py"
# Must match VICTIM_BUCKET in code_detect.py.
BUCKET = "example-t1530-victim"

# Fake identities, shaped like real ARNs but with AWS's placeholder account 111122223333.
ADMIN = "arn:aws:sts::111122223333:assumed-role/FakeAdminRole/fake-session"           # an admin's console session (plays my real one)
ADMIN_ROLE = "arn:aws:iam::111122223333:role/managed/FakeAdminRole"                   # the ROLE itself, not a session of it
OTHER_SESSION = "arn:aws:sts::111122223333:assumed-role/FakeAdminRole/other-session"  # same role, a DIFFERENT session
DEV = "arn:aws:iam::111122223333:user/fake-dev"                                       # an IAM user, like lab-dev


def make_record(event_name, arn, bucket=BUCKET):
    """One complete fake S3 record. AssumedRole if the ARN is an sts session, otherwise IAMUser."""
    # Only 3 fields come from the arguments: exactly the 3 the detection decides on
    # (eventName, userIdentity, bucketName). bucket defaults to the victim bucket.
    # Session ARNs contain ":assumed-role/", so they get type AssumedRole, as in real CloudTrail.
    if ":assumed-role/" in arn:
        identity = {"type": "AssumedRole", "arn": arn}
    else:
        identity = {"type": "IAMUser", "userName": "fake-dev", "arn": arn}
    # Every other field is a fixed fake value, so the record is complete and doesn't trip
    # the malformed-record checks (that's test_malformed.py's job).
    return {
        "eventVersion": "1.11",
        "eventID": "22222222-2222-2222-2222-222222222222",
        "eventTime": "2026-01-01T00:00:00Z",
        "eventName": event_name,
        "userIdentity": identity,
        "sourceIPAddress": "203.0.113.10",
        "userAgent": "fake-agent",
        "requestParameters": {"bucketName": bucket, "key": "fake.csv"},
    }


def allowlist_json(*arns):
    # *arns: any number of ARNs, collected into a tuple.
    # Inside out: dict comprehension {arn: reason} -> json.dumps (JSON text) -> .encode() (bytes).
    return json.dumps({arn: "fake test entry" for arn in arns}).encode()


# One row = one scenario. Columns, in order:
#   1. allow-list file content as bytes, or None = don't create the file at all
#   2. the one log record
#   3. expected number of alert lines
#   4. expected "suppressed by allow list" number
#   5. expect a WARN naming allowlist.json on stderr? (True/False)
# Columns 1-2 are input, 3-5 are expected output. Each row changes ONE thing compared with
# A1, so a red row points at one cause.
CASES = {
    # Baseline: the listed session reads the victim bucket, so it's suppressed.
    "A1 allowed GetObject":   (allowlist_json(ADMIN),      make_record("GetObject", ADMIN),   0, 1, False),
    # Not on the list: alerts.
    "A2 not allowed":         (allowlist_json(ADMIN),      make_record("GetObject", DEV),     1, 0, False),
    # Listing the ROLE doesn't allow its SESSIONS (exact string match): alerts.
    "A3 role not session":    (allowlist_json(ADMIN_ROLE), make_record("GetObject", ADMIN),   1, 0, False),
    # Same as A1 but ListObjects: the allow-list works in find_listobjects too.
    "A4 allowed ListObjects": (allowlist_json(ADMIN),      make_record("ListObjects", ADMIN), 0, 1, False),
    # Other bucket: out of scope. Skipped BEFORE the allow-list check, so 0 alerts AND 0 suppressed.
    "A5 other bucket":        (allowlist_json(ADMIN),      make_record("GetObject", ADMIN, bucket="fake-other-bucket"), 0, 0, False),
    # Same role, different session (e.g. an attacker's new session): not allowed, alerts.
    "A6 other session":       (allowlist_json(ADMIN),      make_record("GetObject", OTHER_SESSION), 1, 0, False),
    # L rows: ADMIN would be allowed by a good file, so "1 alert" proves the fallback is really empty.
    # No file at all: FileNotFoundError, then WARN + empty allow-list.
    "L1 file missing":        (None,                       make_record("GetObject", ADMIN),   1, 0, True),
    # Broken JSON (unfinished string, no closing brace): JSONDecodeError, then WARN.
    "L2 not JSON":            (b'{"arn:',                  make_record("GetObject", ADMIN),   1, 0, True),
    # Valid JSON but a list, not an object: load_allowlist's own ValueError, then WARN.
    "L3 not an object":       (json.dumps([ADMIN]).encode(), make_record("GetObject", ADMIN), 1, 0, True),
}


# parametrize: run test_allowlist once per row; the 5 columns arrive as the 5 names, in order.
# ids = row names, shown in pytest output as [A1 allowed GetObject] etc.
@pytest.mark.parametrize("allowlist, record, alerts, suppressed, warns", CASES.values(), ids=list(CASES))
# tmp_path: pytest fixture, a fresh empty temp folder per row.
def test_allowlist(tmp_path, allowlist, record, alerts, suppressed, warns):
    # Log folder with one file, a.json, holding this row's record in a Records list.
    logs = tmp_path / "logs"
    logs.mkdir()
    (logs / "a.json").write_bytes(json.dumps({"Records": [record]}).encode())
    # The allow-list path is always computed, but the file is only written if column 1 isn't
    # None. For L1 the script is pointed at a path that doesn't exist.
    allow_file = tmp_path / "allowlist.json"
    if allowlist is not None:
        allow_file.write_bytes(allowlist)
    # Copy all current env vars (**os.environ unpacks them) and add the override, so the script
    # reads THIS row's allow-list, never the real one.
    env = {**os.environ, "ALLOWED_ARNS_FILE": str(allow_file)}

    # Run the real script on the log folder, with that env, capturing stdout and stderr as strings.
    result = subprocess.run([sys.executable, SCRIPT, logs], capture_output=True, text=True, env=env)

    # 1. No crash (exit code 0). On failure, pytest shows stderr, i.e. the traceback.
    assert result.returncode == 0, result.stderr
    # 2. Number of alert lines = column 3. Only lines that start with an event name count.
    alert_lines = [line for line in result.stdout.splitlines()
                   if line.startswith(("GetObject ", "ListObjects "))]
    assert len(alert_lines) == alerts
    assert f"alerts {alerts}" in result.stdout.splitlines()
    # 3. The suppressed tally = column 4 (exact text, so the wording must not change).
    assert f"suppressed by allow list {suppressed}" in result.stdout
    # 4. WARN on stderr exactly when column 5 says so. Both sides are True/False, so this fails
    #    for a missing WARN AND for a WARN that shouldn't be there.
    assert ("allowlist.json" in result.stderr) == warns
