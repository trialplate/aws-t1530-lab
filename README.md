AWS-lab README
> **Leaked key + public bucket: attack, fix, detect**
> 
> 
> *I made two common AWS mistakes on purpose, attacked them, fixed them, and wrote a Python detector that finds the attack in CloudTrail logs.* (MITRE ATT&CK T1530, Data from Cloud Storage)
> 
> ### The story
> 
> A public bucket and a leaked access key are two of the most common ways data gets out of S3. I made both mistakes on purpose in my own AWS account, with CloudTrail logging turned on. Then I played the attacker twice: once anonymously, the way an automated scanner would, and once with the access key, treated as leaked. Both times I walked out with `customers.csv` (fake customer data).
> 
> Then I fixed it. I turned on Block Public Access, killed and replaced the key, and cut the user down to one permission: uploading to `uploads/`. The same attack came back `AccessDenied`.
> 
> Fixing it stops the next attack. It doesn't tell you whether the last one worked. At a real company, the next question would be: *did anyone actually get `customers.csv`, and do we have to tell our customers? No level of assurance could be had without actually going through the logs.*
> 
> So I wrote `code_detect.py`. It reads every CloudTrail log in a folder and flags every listing and download of the bucket: who, what, when, from where, and whether it worked. It flags denied attempts too. *Even if access is denied, that still means people are trying.*
> 
> ### Results
> 
> - *I ran the attacks myself, so I knew exactly what should alert.* On the real logs (18 files, 86 events), the detector flagged all 5: the anonymous download, the leaked key's listing and download, and the same key's denied attempts after the fix.
> - *It hid my own admin activity but never the attacker.* My 4 admin reads were counted, not silently dropped.
> - 32 automated tests. *They're proven to catch bugs: I broke lines on purpose and watched the right tests fail.*
> - *Limits: a small lab, and only two S3 events* (`GetObject` and `ListObjects`).

### Sample output

A real run on the lab's 18 CloudTrail files (account ID, IP and bucket name replaced with placeholders):

text

```
== 111122223333_CloudTrail_us-east-2_20261114T1920Z_RhNyIItEuSu0xdXR.json ==
…(one header per log file, 18 in total)
GetObject 2026-11-14T20:16:14Z anonymous customers.csv 203.0.113.10 OK [curl/8.7.1]
GetObject 2026-11-14T20:16:54Z lab-dev customers.csv 203.0.113.10 OK [Boto3/1.44.3 …]
ListObjects 2026-11-14T20:16:54Z lab-dev example-t1530-victim 203.0.113.10 OK [Boto3/1.44.3 …]
GetObject 2026-11-15T16:52:07Z lab-dev customers.csv 203.0.113.10 AccessDenied [Boto3/1.44.3 …]
ListObjects 2026-11-15T16:52:07Z lab-dev example-t1530-victim 203.0.113.10 AccessDenied [Boto3/1.44.3 …]
alerts 5
suppressed by allow list 4
duplicates skipped 0
malformed files skipped 0
malformed records skipped 0
```

### How it works

1. Reads every log in the folder, `.json` and `.json.gz` (the format CloudTrail actually delivers), in time order.
2. Skips damaged files and records with a warning and a count, and keeps going.
3. Drops repeat copies of the same event.
4. Flags every listing and download of the target bucket unless the exact identity is on the allow-list. Each run ends with five totals: alerts, suppressed, duplicates, damaged files, damaged records.

### Three decisions

**It fails loud.** If the allow-list file is missing or broken, the script warns and alerts on everything. The worst case is extra noise from my own reads, never a missed attack.

**It allows exact identities, not accounts.** The stolen key lived in the same AWS account as me, so allowing the account would have hidden the attack. The allow-list matches my exact console session and nothing else.

**Denied attempts alert too.** *A failed attempt means the attack was blocked, but someone is still trying.* The alert line shows who and from where, which is the next lead.

### What I learned

- **Visibility is a choice you make ahead of time.** *S3 data events are off by default. Security practitioners must be proactive in knowing their blind spots.*
- **A check only counts if it could have failed.** Early on, my listing detector "passed" while printing the download record twice. Only printing the event name exposed it.
- **The worst failure is going quiet.** A reader that only knew `.json` would report zero alerts on real CloudTrail output and never error. A crash at least tells you something is wrong.

### Limits

- Small lab, two S3 events (`GetObject`, `ListObjects`), logs read after the fact, not in real time.
- The target bucket is hard-coded, and files are picked by name, so a misnamed log is missed.
- A stolen key that's on the allow-list gets through. IP, user agent and timing are the backup signals.
- In production I'd use Athena or GuardDuty's S3 protection for this. I built it by hand to learn what's in the logs.

### Built with

Python (standard library), pytest, uv, Git, Claude Code.

### Run it

bash

```bash
uv sync
cp allowlist.example.json allowlist.json
uv run python code_detect.py /path/to/cloudtrail/logs
uv run pytest
```