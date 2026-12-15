#Imports the json module, which allows files of this type to be read/parsed
#Imports sys, gzip and pathlib modules
#Sys for interpretor calls, pathlib for handling paths as objects, and gzip for .json.gz log handling 
#os for reading environment variables (ALLOWED_ARNS_FILE picks the allow-list json file)
import json
import sys
import os
import gzip
from pathlib import Path

def read_records(path):
      """
      Opens one CloudTrail log file and returns the list stored under its "Records" key.
      path is a pathlib Path. path.suffix is only the last extension, so x.json.gz gives ".gz".
      If the suffix is ".gz", gzip.open decompresses the file as it's read; "rt" means read as text,
      so json.load gets the same kind of text object as from a plain open(). Otherwise the
      file is opened normally with "r" (read) and utf-8 encoding.
      json.load turns the JSON text into Python objects; for a valid log that's a dict whose "Records" key holds the list of events.
      Decides how to open by file name only: a gzip file without .gz (or the reverse) raises an error, and the main loop skips and counts it.
      isinstance(x, dict) returns True or False. Two shape checks raise ValueError with a reason: the top level must be a dict,
      and data.get("Records") must be a list (.get gives None instead of a KeyError when the key is missing).
      File level only: this function doesn't check the records inside the list.
      """
      if path.suffix == ".gz":
            with gzip.open(path, "rt", encoding="utf-8") as f:
                  data = json.load(f)
      else:
            with open(path, "r", encoding="utf-8") as f:
                  data = json.load(f)
      if not isinstance(data, dict):
            raise ValueError("top level is not a JSON object")
      records = data.get("Records")
      if not isinstance(records, list):
            raise ValueError("no Records list")
      return records

def load_allowlist(path):
      """Reads the allow-list JSON file and returns it as a dict: key = userIdentity.arn, value = why it's allowed. 
      Only reads and checks shape, like read_records. No error handling at this level - the caller decides how to interpret an error code. Missing or unreadable -> OSError
      Not valid JSON -> json.JSONDecodeError, a type of ValueError
      Valid JSON but not a proper type of object -> ValueError """

      with open(path, "r", encoding="utf-8") as f: 
            data = json.load(f)
      if not isinstance(data, dict): 
            raise ValueError("top level is not a JSON object")
      return data 


###CONSTANTS### 
#Declares the victim bucket constant to be used in detection logic 
VICTIM_BUCKET = "example-t1530-victim"

#Path to JSON allow-list; aws identities whose S3 access is to be expected. Loaded from a JSON file (key = userIdentity.arn, value = why it's allowed)
#Default: allowlist.json next to this script. Override with the env var ALLOWED_ARNS_FILE
ALLOWLIST_FILE = Path(os.environ.get("ALLOWED_ARNS_FILE") or Path(__file__).parent / "allowlist.json")
try:
      ALLOWED_ARNS = load_allowlist(ALLOWLIST_FILE)
except (ValueError, OSError) as err: 
      print(f"WARN {ALLOWLIST_FILE}: {type(err).__name__}: {err} - running with an EMPTY allow-list, nothing will be suppressed", file=sys.stderr)
      ALLOWED_ARNS = {}

#Default folder of CloudTrail logs, relative to the repo root. Can be overriden on the command line. 
LOG_DIR = "lab-data/logs"

#Uses the folder given on the command line if there is one, otherwise the LOG_DIR default (set in constants)
#Passed to the command line via {python code_detect.py [PATH]}
log_dir = Path(sys.argv[1]) if len (sys.argv) > 1 else Path(LOG_DIR)

###FUNCTIONS### 

def who(record):
      """
      Returns a readable name for who made the request, from the record's userIdentity.
      IAMUser -> userName. AssumedRole (temporary credentials from assuming a role) -> the full arn.
      Anything else (e.g. AWSService, AWSAccount) -> accountId if present, otherwise the type.
      userIdentity missing or null is treated as {} (`or {}`), so the result is "unknown" instead of a crash.
      """
      identity = record.get("userIdentity") or {}
      if identity.get("type") == "IAMUser": 
            return identity.get("userName", "unknown IAM user")
      if identity.get("type") == "AssumedRole":
            return identity.get("arn", "unknown role")
      return identity.get("accountId") or identity.get("type", "unknown")


def is_allowed(record):
      """
      Returns True if the record's userIdentity.arn is a key in ALLOWED_ARNS, otherwise False.
      userIdentity missing or null, or no arn (e.g. AWSService), gives False: an identity that
      can't be read can't be proven allowed, so the record still alerts.
      """
      identity = record.get("userIdentity") or {}
      arn = identity.get("arn")
      return arn in ALLOWED_ARNS

def find_alerts(records):
      """Looks at each record once. Alerts on GetObject or ListObjects in the victim bucket. The if/elif/else on eventName picks the target column: key (the file) for GetObject, bucketName for ListObjects. Any other event is skipped as it lies outside of the scope of this project. 
      Allowed identities are counted, not printed.
      A missing field prints "unknown"; a missing errorCode means the call succeeded ("OK").
      Returns (alerts, suppressed): lines printed, and records the allow-list hid.
      """
      alerts = 0 
      suppressed = 0 
      for record in records: 
            params = record.get("requestParameters") or {}
            name = record.get("eventName")
            if name == "GetObject":
                  target = params.get("key") or "unknown"
            elif name == "ListObjects":
                  target = params.get("bucketName") or "unknown"
            else:
                  continue
            if params.get("bucketName") != VICTIM_BUCKET:
                  continue
            if is_allowed(record):
                  suppressed += 1 
                  continue
            print(name, record.get("eventTime") or "unknown", who(record), target, record.get("sourceIPAddress") or "unknown", record.get("errorCode", "OK"), record.get("userAgent") or "unknown")
            alerts += 1
      return alerts, suppressed


def drop_malformed(records, path):
      """
      Record-level check: returns only the records that are dicts with an eventName.
      Each rejected record gets one WARN line on stderr with the file name and its position
      in the Records list (counting from 0), since a broken record may have no eventID.
      eventName that's missing or null both count (`.get(...) is None`).
      Must run before drop_seen, which calls record.get() and would crash on a non-dict.
      One job per function: read_records = file, drop_malformed = record shape, drop_seen = duplicates.
      The caller counts the skips as len(records) - len(kept).
      """
      kept = []
      for position, record in enumerate(records):
            if not isinstance(record, dict):
                  print(f"WARN {path.name}: record {position}: not a dict", file=sys.stderr)
                  continue
            if record.get("eventName") is None: 
                  print(f"WARN {path.name}: record {position}: no eventName", file=sys.stderr)
                  continue
            kept.append(record)
      return kept


def drop_seen(records, seen_ids):
      """
      Returns only the records whose eventID hasn't been seen earlier in this run,
      and adds each new eventID to seen_ids (a set shared across all files).
      A record with no eventID is always kept: it can't be proven to be a duplicate.
      """
      kept = []
      for record in records: 
            event_id = record.get("eventID")
            if event_id is None:
                  kept.append(record)
                  continue
            if event_id in seen_ids:
                  continue
            seen_ids.add(event_id)
            kept.append(record)
      return kept 

###MAIN LOOP###
#Loops over every .json and .json.gz file in the folder in time order (filenames start with a timestamp).
#Per file: read_records -> drop_malformed -> drop_seen -> GetObject / ListObject detections. Each step runs once, on the previous step's output.
#A file read_records can't use is skipped with a WARN line and counted; the loop moves on to the next file.
#The five totals add up across every file and print at the end.
total_alerts = 0 
total_hidden = 0 
total_dupes = 0 
total_bad_files = 0 
total_bad_records = 0 
seen_ids = set()
paths = sorted([*log_dir.glob("*.json"), *log_dir.glob("*.json.gz")])                  
for path in paths: 
      print ("==", path.name, "==")
      try:
            records = read_records(path)
      except (ValueError, OSError, EOFError) as err:
            print(f"WARN {path.name}: {type(err).__name__}: {err}", file=sys.stderr)    
            total_bad_files += 1
            continue    
      good_records = drop_malformed(records, path)
      total_bad_records += len(records) - len(good_records)  
      new_records = drop_seen(good_records, seen_ids) 
      total_dupes += len(good_records) - len(new_records)  
      alerts, hidden = find_alerts(new_records)    
      total_alerts += alerts
      total_hidden += hidden 
print("alerts", total_alerts)
print("suppressed by allow list", total_hidden)
print("duplicates skipped", total_dupes)
print("malformed files skipped", total_bad_files)
print("malformed records skipped", total_bad_records)
