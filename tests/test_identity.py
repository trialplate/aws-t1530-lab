#Checks the "who" column (3rd word of each alert line)
#Two events, two different identities, one log file: 
#   GetObject by IAM user "fake-dev" -> must print fake_deve
#   ListObjects by anonymous -> line must say anonymous 
# Different identities, so a line showing the wrong person can't pass into the script by accident. 
#Added because mutation M4 (lack of proper account type passed to who()) broke this column unnoticed, and the merger of the find_getobject and find_listobject rewrites this 


import json
import os
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).parent.parent / "code_detect.py"
BUCKET = "example-t1530-victim" 

IAM_USER = {"type": "IAMUser", "userName": "fake-dev",
            "arn": "arn:aws:iam::111122223333:user/fake-dev"}
ANONYMOUS = {"type": "AWSAccount", "principalId": "", "accountId": "anonymous"}

def make_record(event_id, event_name, identity, params):
    """One complete fake S3 record; the 4 arguments are the fields that differ"""
    return {
        "eventVersion": "1.11",
        "eventID": event_id, 
        "eventTime": "2026-01-01T00:00:00Z",
        "eventName": event_name,
        "userIdentity": identity, 
        "sourceIPAddress": "203.0.113.10",
        "userAgent": "fake-agent",
        "requestParameters": params, 
    }

def test_identity_column(tmp_path): 
    records = [
        make_record("44444444-4444-4444-4444-444444444444", "GetObject", IAM_USER,
                    {"bucketName": BUCKET, "key": "fake.csv"}),
        make_record("55555555-5555-5555-5555-555555555555", "ListObjects", ANONYMOUS,
                    {"bucketName": BUCKET, "list-type": "2"}),
    ]
    logs = tmp_path / "logs"
    logs.mkdir()
    (logs / "a.json").write_text(json.dumps({"Records": records}))
    allow_file = tmp_path / "allowlist.json"
    allow_file.write_text("{}")
    env = {**os.environ, "ALLOWED_ARNS_FILE": str(allow_file)}

    result = subprocess.run([sys.executable, SCRIPT, logs], capture_output=True, text=True, env=env)

    assert result.returncode == 0, result.stderr
    seen = []
    for line in result.stdout.splitlines():
        fields = line.split()
        if fields and fields[0] in ("GetObject", "ListObjects"):
            seen.append((fields[0], fields[2], fields[3]))
    assert seen == [("GetObject", "fake-dev", "fake.csv"), ("ListObjects", "anonymous", BUCKET)]