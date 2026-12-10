# TODO: rewrite every comment in this file in my own words. Claude wrote them as study notes.
#
# What this file tests: damaged input. Broken files, broken records, missing fields.
# The script must never crash on bad data: it skips what it can't use (and counts it),
# and still alerts on what it can, printing "unknown" where a field is missing.
# How: each row of CASES writes fake log file(s) into a temp folder, runs code_detect.py
# on that folder as a separate program, and checks what the script printed.

import json        # turns Python dicts into JSON text for the fake log files
import os          # os.environ: copies the current env vars and adds ALLOWED_ARNS_FILE
import subprocess  # runs code_detect.py as a separate program, like typing it in the terminal
import sys         # sys.executable = the Python that's running pytest; reused to run the script
import gzip
from pathlib import Path

import pytest      # parametrize: run the test function once per row of CASES

# The script under test. __file__ is this file; .parent = tests/; .parent again = project root.
SCRIPT = Path(__file__).parent.parent / "code_detect.py"
# Must match VICTIM_BUCKET in code_detect.py, or no fake record would ever reach the detection.
BUCKET = "example-t1530-victim"

def good_getobject(**changes):
    """A complete, fake GetObject record. changes overrides any field."""
    # A record the detection SHOULD alert on: GetObject, on the victim bucket, by an IAM user
    # (fake-dev) who isn't on any allow-list.
    record = {
        "eventVersion": "1.11",
        "eventID": "11111111-1111-1111-1111-111111111111",
        "eventTime": "2026-01-01T00:00:00Z",
        "eventName": "GetObject",
        "userIdentity": {"type": "IAMUser", "userName": "fake-dev",
                         "arn": "arn:aws:iam::111122223333:user/fake-dev"},
        "sourceIPAddress": "203.0.113.10",   # 203.0.113.x is reserved for documentation: never a real IP
        "userAgent": "fake-agent",
        "requestParameters": {"bucketName": BUCKET, "key": "fake.csv"},
    }
    # **changes collects keyword arguments into a dict: good_getobject(userIdentity=None)
    # gives changes = {"userIdentity": None}. .update() overwrites those fields (or adds new ones).
    record.update(changes)
    return record

def good_listobjects(**changes):
    """A complete, fake ListObjects record: good_getobject with eventName and requestParameters swapped. changes override any field"""
    # Built on good_getobject so both records share every other field. requestParameters has
    # no "key": a list request targets the whole bucket, not one file (same as the real log).
    record = good_getobject(eventName="ListObjects", requestParameters={"bucketName": BUCKET, "list-type": "2"})
    record.update(changes)
    return record

def without(key, make=good_getobject):
    # A record with one field removed entirely (missing, which is different from set to None).
    # make is a FUNCTION (no brackets): which record builder to use. make() calls it.
    # Default = good_getobject, so without("eventName") still builds a GetObject record.
    record = make()
    del record[key]
    return record


def as_json(obj):
    # Python object -> JSON text -> bytes, ready to be written as a file's content.
    return json.dumps(obj).encode()

def as_gz(obj):
    #Same as as_json, then gzip-compressed: the bytes of a real .json.gz file 
    return gzip.compress(as_json(obj))


# One row = one scenario. Columns, in order:
#   1. files:     {file name: file content as bytes}. Written into the logs/ subfolder
#   2. alerts:    how many alert lines (starting "GetObject " / "ListObjects ") must be printed
#   3. must_show: text that must appear somewhere in stdout ([] = nothing extra to check)
#   4. tallies:   the four summary numbers (suppressed, duplicates, bad files, bad records)   
#   Every row runs with an EMPTY allow-list (decision 11), so nothing here depends on the    
#   real local allowlist.json and nothing is ever suppressed. 
CASES = {
    # Control: one good record, 1 alert, nothing skipped. Proves the setup works; if this
    # row fails, no other row's result means anything.
    "01 control":         ({"a.json": as_json({"Records": [good_getobject()]})}, 1, [], (0, 0, 0, 0)),
    # 02-07: broken FILES. read_records raises, the main loop prints a WARN and counts a bad file.
    # File ends mid-JSON (like a cut-off download): JSONDecodeError.
    "02 cut off json":    ({"a.json": b'{"Records": ['}, 0, [], (0, 0, 1, 0)),
    # Zero bytes: also JSONDecodeError.
    "03 empty file":      ({"a.json": b""}, 0, [], (0, 0, 1, 0)),
    # Valid JSON, wrong shape: no "Records" key, so ValueError("no Records list").
    "04 no Records key":  ({"a.json": as_json({"Logs": [good_getobject()]})}, 0, [], (0, 0, 1, 0)),
    # "Records" is null instead of a list: same check, same error.
    "05 Records null":    ({"a.json": as_json({"Records": None})}, 0, [], (0, 0, 1, 0)),
    # Top level is a list, not an object: ValueError("top level is not a JSON object").
    "06 top-level list":  ({"a.json": as_json([good_getobject()])}, 0, [], (0, 0, 1, 0)),
    # Named .gz but isn't gzip data: gzip raises BadGzipFile (a kind of OSError).
    "07 fake gz":         ({"a.json.gz": b"not gzip"}, 0, [], (0, 0, 1, 0)),
    # 08-09: broken RECORDS inside a good file. drop_malformed removes them and counts a bad record.
    # "oops" is a string, not a dict: dropped. The good record next to it still alerts.
    "08 non-dict record": ({"a.json": as_json({"Records": ["oops", good_getobject()]})}, 1, [], (0, 0, 0, 1)),
    # No eventName: can't tell what the event was, so dropped.
    "09 no eventName":    ({"a.json": as_json({"Records": [without("eventName")]})}, 0, [], (0, 0, 0, 1)),
    # 10-13: MISSING FIELDS. Not counted as malformed: the record is still usable.
    # No eventTime: still alerts, time printed as "unknown".
    "10 no eventTime":    ({"a.json": as_json({"Records": [without("eventTime")]})}, 1, ["unknown"], (0, 0, 0, 0)),
    # userIdentity is null: who() treats it as {} and prints "unknown".
    "11 identity null":   ({"a.json": as_json({"Records": [good_getobject(userIdentity=None)]})}, 1, ["unknown"], (0, 0, 0, 0)),
    # An AWS service made the call (no userName, no arn): who() falls back to the type.
    "12 AWSService":      ({"a.json": as_json({"Records": [good_getobject(userIdentity={"type": "AWSService", "invokedBy": "s3.amazonaws.com"})]})}, 1, ["AWSService"], (0, 0, 0, 0)),
    # requestParameters is null: no bucketName, so it can't be the victim bucket. Skipped
    # quietly (out of scope), not alerted and not counted anywhere.
    "13 params null":     ({"a.json": as_json({"Records": [good_getobject(requestParameters=None)]})}, 0, [], (0, 0, 0, 0)),
    # 14-15: across records and files.
    # Same eventID twice (CloudTrail can deliver an event more than once): drop_seen keeps the first.
    "14 duplicate":       ({"a.json": as_json({"Records": [good_getobject(), good_getobject()]})}, 1, [], (0, 1, 0, 0)),
    # a.json is broken, b.json is good: one bad file must not stop the run.
    "15 bad then good":   ({"a.json": b'{"Records": [', "b.json": as_json({"Records": [good_getobject()]})}, 1, [], (0, 0, 1, 0)),
    # 16-17 (gap B, decision 8): ListObjects twins of rows 10 and 11. Each changes only the
    # event name, so if 10 passes and 16 fails, the bug is in the ListObjects path.
    "16 LO no eventTime": ({"a.json": as_json({"Records": [without("eventTime", make=good_listobjects)]})}, 1, ["unknown"], (0, 0, 0, 0)),   # unchanged
    "17 LO identity null": ({"a.json": as_json({"Records": [good_listobjects(userIdentity=None)]})}, 1, ["unknown"], (0, 0, 0, 0)),   # unchanged
    "18 gz only":         ({"a.json.gz": as_gz({"Records": [good_getobject()]})}, 1, [], (0, 0, 0, 0)),                                # NEW
    "19 json+gz twin":    ({"a.json": as_json({"Records": [good_getobject()]}), "a.json.gz": as_gz({"Records": [good_getobject()]})}, 1, [], (0, 1, 0, 0)),   # NEW
    "20 mixed folder":    ({"a.json": as_json({"Records": [good_getobject()]}), "b.json.gz": as_gz({"Records": [good_getobject(eventID="33333333-3333-3333-3333-333333333333")]})}, 2, [], (0, 0, 0, 0)),   # NEW
    "21 renamed copy":    ({"a.json": as_json({"Records": [good_getobject()]}), "a-copy.json": as_json({"Records": [good_getobject()]})}, 1, [], (0, 1, 0, 0)),   # NEW
    "22 ignored names":   ({"notes.txt": as_json({"Records": [good_getobject()]}), "a.json.bak": as_json({"Records": [good_getobject()]}), "a.gz": as_gz({"Records": [good_getobject()]})}, 0, [], (0, 0, 0, 0)),   # NEW
}                                                                                                                                     # unchanged


# parametrize: run test_malformed once per row. Each row's 4 columns arrive as the 4 names
# in the string, in that order. ids = the row names, shown in pytest output as [01 control] etc.
@pytest.mark.parametrize("files, alerts, must_show, tallies", CASES.values(), ids=list(CASES))
# tmp_path is a pytest FIXTURE: a fresh, empty temp folder for every row, so rows never
# share files and the real lab-data/ is never touched.
def test_malformed(tmp_path, files, alerts, must_show, tallies):
    # Write each fake file from column 1 into a logs/ subfolder. Not tmp_path itself:
    # the allow-list file below would then be picked up by glob("*.json") as a log.
    logs = tmp_path / "logs"
    logs.mkdir()
    for name, content in files.items():
        (logs / name).write_bytes(content)
    # An empty allow-list for this row only (decision 11): "{}" is a valid JSON object
    # with no entries, so it loads without a WARN and suppresses nothing.
    allow_file = tmp_path / "allowlist.json"
    allow_file.write_text("{}")
    env = {**os.environ, "ALLOWED_ARNS_FILE": str(allow_file)}

    # Run the real script on the logs folder, with that env.
    # capture_output + text: keep stdout and stderr as strings instead of printing them.
    result = subprocess.run([sys.executable, SCRIPT, logs], capture_output=True, text=True, env=env)

    # 1. No crash. Exit code 0 = finished normally. On failure, pytest shows stderr (the traceback).
    assert result.returncode == 0, result.stderr
    # 2. Number of alert lines. Keep only stdout lines that start with an event name; the
    #    trailing space stops e.g. "GetObjectAcl" from counting.
    alert_lines = [line for line in result.stdout.splitlines()
                   if line.startswith(("GetObject ", "ListObjects "))]
    assert len(alert_lines) == alerts
    assert f"alerts {alerts}" in result.stdout.splitlines()
    # 3. Extra text that must appear (e.g. "unknown"). Searches ALL of stdout, not one line.
    for text in must_show:
        assert text in result.stdout
    # 4. The four tally lines. Unpack the tuple into four names, then check each line's exact
    #    text, so the tally wording in code_detect.py must not change.
    suppressed, dupes, bad_files, bad_records = tallies
    assert f"suppressed by allow list {suppressed}" in result.stdout
    assert f"duplicates skipped {dupes}" in result.stdout
    assert f"malformed files skipped {bad_files}" in result.stdout
    assert f"malformed records skipped {bad_records}" in result.stdout
    # 5. If anything was skipped, the WARN on stderr must name the file (a.json in every such row).
    if bad_files or bad_records:
        assert "a.json" in result.stderr
