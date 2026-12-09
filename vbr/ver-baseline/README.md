# vbr-baseline

Python script to record the security settings of Veeam Backup & Replication as an approved baseline, and to compare a later state against it.

## The idea

### Attacks with AI agents

Attackers now use AI agents. A human operator gives the agent a goal. The agent then works mostly on its own: it explores the network, reads configuration files, collects credentials and tries another way when something fails. It does this at machine speed.

Public reports show that this is real:

- **Anthropic, November 2025:** A state-sponsored group used an AI agent to run most of an espionage campaign against about 30 organizations, with little human involvement.
- **Palo Alto Unit 42, November 2026:** More than 10 campaigns between July and September 2026 used autonomous agents. Attacks that used to take days or weeks took hours. In one case, the agent tried stolen passwords against related companies on the same network.
- **ReliaQuest, 2026:** A toolkit called Gryxa keeps watching a host after defenders remove the visible implant, so the attacker sees the cleanup. Partial containment triggers countermeasures.

### The problem: the second round

An agent does not forget. After the first round, it knows the infrastructure, the configuration and the credentials. If the cleanup is not complete, it comes back quickly. This time it does not need trial and error, so detection that looks for failed logins and denied actions sees very little.

The backup server is a prime target. It stores credentials for hypervisors, storage and repositories, and it controls the last way back after an attack.

### Scenario

1. An agent reaches the Veeam backup server. It quietly adds what it needs for later: a user with an administrator role, a credential record, its own encryption key, a malware detection exclusion, shorter retention on some jobs.
2. The attack is detected. The team rebuilds the backup server and restores the configuration from the configuration backup. This is the normal procedure.
3. The configuration backup was created after step 1. The restore brings everything back. Nobody checks it, because the configuration backup is treated as clean.
4. The agent returns and uses what it left behind.

No public report describes this exact attack on Veeam yet. The scenario combines the agent behavior from the reports above with how a configuration restore works.

### What this script does

While the environment is known to be good, the script exports the security-relevant settings into a snapshot. Two people review and approve the snapshot. It then becomes a baseline.

After an incident, you restore the configuration backup into an isolated sandbox, take a new snapshot there and compare it with the baseline. Every difference must be explained before the configuration goes back into production.

### Sources

- Anthropic: [Disrupting the first reported AI-orchestrated cyber espionage campaign](https://www.anthropic.com/news/disrupting-AI-espionage)
- Palo Alto Unit 42: [Autonomous AI agent threat campaigns](https://unit42.paloaltonetworks.com/autonomous-ai-agent-threat-campaigns)
- ReliaQuest: [Threat Spotlight: Gryxa AI-built toolkit](https://reliaquest.com/blog/threat-spotlight-gryxa-ai-built-toolkit/)

## What is exported

- MFA setting, users and groups with roles and MFA status, roles
- Registered REST applications
- Credential records and cloud credentials (no passwords)
- Encryption passwords (hint, modification time), KMS servers
- Configuration backup settings
- Event forwarding (syslog, SNMP), email and notification settings
- Malware detection settings, exclusions, suspicious file masks, YARA rules
- Managed servers, repositories, scale-out repositories, proxies
- Jobs: repository, retention, encryption, included and excluded objects
- Global VM exclusions
- Security & Compliance Analyzer results and schedule

If an endpoint is not available, the category is skipped and listed under `SkippedCategories` in the snapshot.

## Setup

```
pip install -r requirements.txt
cp .env.example .env
chmod +x vbr-baseline.py
```

Edit `.env` (host, port, account, folders).

`VBR_SNAPSHOT_DIR` and `VBR_BASELINE_DIR` are used by all commands, so you do not need to give the folders on the command line. To use another folder for one run, add `--baseline-dir DIR` (approve, check, verify) or `--out DIR` (export, check). Use `--env-file FILE` before the command to load a different settings file, for example one per backup server.

### Credentials

The script logs in with a Veeam user account. Set `VBR_USERNAME` and `VBR_PASSWORD` in `.env`. If `VBR_PASSWORD` is empty, the script asks for it when it runs in a terminal.

Veeam does not allow MFA for API logins, so MFA must be disabled for this account. The account needs the Backup Administrator role (see Permissions). Allow only administrators to read the `.env` file.

### Certificate

The script accepts the self-signed certificate of the Veeam server without any setup. This is meant for test environments. For production, set `VBR_CERT_SHA256` in `.env` to the SHA256 fingerprint of the server certificate. The script then connects only if the server presents exactly this certificate.


### Permissions

Use an account with the **Backup Administrator** role. Several important categories can only be read by this role: users and groups, MFA settings and configuration backup settings.

Because the account has full rights and no MFA, protect it well: Use a dedicated account with a long password, allow access to the REST API port (9419 or 443) only from the machine that runs the script, and watch the logins of this account in your SIEM.

If a category cannot be read, the script skips it, lists it under `SkippedCategories` and prints a warning with HTTP 403. If no category can be read at all, no snapshot is written.

## How it works

### 1. Create a snapshot

```
./vbr-baseline.py export
./vbr-baseline.py export --run-analyzer
```

Example output:

```
Snapshot written: snapshots/snapshot-vbr01.company.local-20261209-125436.json
SHA256: 499671015fb59fd335c86c89900f07f8a01841699e6736ff0e85390d7f0b5df0
```

The snapshot is a JSON file in `VBR_SNAPSHOT_DIR`. A `.sha256` file with its hash is written next to it. `--run-analyzer` starts the Security & Compliance Analyzer first.

### 2. Approve the snapshot

```
./vbr-baseline.py approve
```

Without arguments, the script takes the newest snapshot from `VBR_SNAPSHOT_DIR`. To choose another one, use `--choose`. The script then lists the snapshots (newest first) and marks the ones that are already approved. You can also give a file directly: `approve snapshots/snapshot-....json`.

The script shows all differences to the last approved baseline. For the first baseline, every item is shown as `Added`, so review the full list carefully. You confirm by typing `APPROVE`. The script then asks for two different approvers and a reason. For a scheduled or scripted run, give them as options: `--approver "Anna Example" --approver "Ben Sample" --reason "CHG-4711"`.

A snapshot that is already approved cannot be approved again.

Example output (a new job and a second proxy were added since the last baseline):

```
Snapshot: snapshots/snapshot-vbr01.company.local-20261209-125436.json (created 2026-12-09 12:54:36 UTC)

Changes since approved baseline approval-20261209-125434.json:
Severity  Category  Change  Item                   Property  Baseline  Current
--------  --------  ------  ---------------------  --------  --------  --------------------------------------
High      Jobs      Added   Exchange                                   id=j4; isDisabled=false; name=Excha...
Medium    Proxies   Added   proxy02.company.local                      description=VMware proxy; id=p2; na...
High          1 difference(s)
Medium        1 difference(s)
Type APPROVE to confirm that every change above is known and legitimate: APPROVE
Approver 1: Anna Example
Approver 2: Ben Sample
Reason (e.g. change ticket): CHG-4711 new Exchange job and second proxy
Approved: baselines/approval-20261209-125437.json
Record this hash outside the Veeam environment (e.g. change ticket): b532f15670ee4d8c6db3fd3725a980c19f4bc235e932fbc98059befb6ad6f457
```

Example output of `--choose`:

```
 Nr  Created                 Server                  Skipped  Approved File
  1  2026-12-09 12:54:46 UTC vbr01.company.local           0           snapshot-vbr01.company.local-20261209-125446.json
  2  2026-12-09 12:54:36 UTC vbr01.company.local           0  yes      snapshot-vbr01.company.local-20261209-125436.json
  3  2026-12-09 12:54:26 UTC vbr01.company.local           0  yes      snapshot-vbr01.company.local-20261209-125426.json

Snapshot to approve [1-3, Enter = 1]:
```

The script then writes these files into the baseline folder:

- a copy of the snapshot
- an approval record (who, when, why, hash of the snapshot, hash of the previous approval)
- a CSV file with the reviewed differences

Each approval contains the hash of the previous one. This creates a chain, and any later change to a file breaks it. At the end, the script prints the hash of the new approval. Store this hash outside the Veeam environment, for example in the change ticket.

Only the last 10 baselines are kept (`VBR_KEEP_LAST` or `--keep-last`).

### 3. Check

```
./vbr-baseline.py check --expected-sha256 <hash from ticket>
```

The script:

1. verifies the chain and compares the latest approval with the hash from the ticket
2. shows a numbered list of the baselines (newest is number 1)
3. asks which baseline to use as reference
4. asks what to compare with:
   - Enter: take a new snapshot of the current state
   - a number: compare with another baseline (the older one is used as reference)
5. shows all differences, sorted by severity (Critical, High, Medium)

Example output after an attack. The agent added an administrator, disabled MFA for the backup admin, added a malware detection exclusion, created its own encryption password and assigned it to a job, reduced the retention of a job from 30 to 3 days and redirected syslog:

```
Approval chain OK, 2 baseline(s).

 Nr  Approved                Approved by                     Server                  Reason
  1  2026-12-09 12:54:37 UTC Anna Example, Ben Sample        vbr01.company.local     CHG-4711 new Exchange job and second proxy
  2  2026-12-09 12:54:34 UTC Anna Example, Ben Sample        vbr01.company.local     CHG-4700 initial baseline

Baseline to compare against [1-2, Enter = 1]:
Compare with: Enter = current state (new snapshot), or another baseline [1-2]:
Snapshot written: snapshots/snapshot-vbr01.company.local-20261209-125446.json
SHA256: f645f3b804f1c828155f826af49f119b4fe7243d161e3584a445b07273a68b8e

Reference: baseline approved 2026-12-09 12:54:37 UTC by Anna Example, Ben Sample
Compared:  snapshots/snapshot-vbr01.company.local-20261209-125446.json

Severity  Category             Change   Item                 Property                                Baseline              Current
--------  -------------------  -------  -------------------  --------------------------------------  --------------------  --------------------------------------
Critical  EncryptionPasswords  Added    temp key                                                                           hint=temp key; id=e2; modificationT...
Critical  EventForwarding      Changed  EventForwarding      syslogServer.serverName                 syslog.company.local  10.66.6.6
Critical  MalwareExclusions    Added    sql01                                                                              autoScanDisabled=true; id=x1; name=...
Critical  Users                Changed  COMPANY\backupadmin  mfaEnabled                              true                  false
Critical  Users                Added    COMPANY\svc-monitor                                                                id=u4; isServiceAccount=true; mfaEn...
High      Jobs                 Changed  SAP                  storage.retentionPolicy.quantity        30                    3
High      Jobs                 Changed  Weekly File Server   storage.advancedSettings.storageDat...  <null>                e2
High      Jobs                 Changed  Weekly File Server   storage.advancedSettings.storageDat...  <null>                true

Critical      5 difference(s)
High          3 difference(s)
CSV written: diff.csv
```

Long values are shortened in the table. The CSV file contains them in full.

Options: `--csv FILE` saves the result as CSV, `--snapshot FILE` uses an existing snapshot instead of asking.

Exit codes: `0` no differences, `1` differences, `2` critical differences, `3` error. This makes a scheduled check easy.

### Verify the chain only

```
./vbr-baseline.py verify --expected-sha256 <hash from ticket>
```

Example output:

```
2026-12-09 12:54:34 UTC  approval-20261209-125434.json  approved by Anna Example, Ben Sample
2026-12-09 12:54:37 UTC  approval-20261209-125437.json  approved by Anna Example, Ben Sample
Chain OK, 2 approval(s).
Latest approval SHA256: b532f15670ee4d8c6db3fd3725a980c19f4bc235e932fbc98059befb6ad6f457
```

## Limits

- Anyone with write access to the baseline folder could rebuild the whole chain. The external hash of the latest approval detects this.
- When retention deletes the oldest baseline, the next one points to a file that no longer exists. The chain check accepts this for the oldest file only.
- On immutable storage, old baselines can be deleted only after the lock period expires. Until then, the script shows a warning and keeps the files.
- The REST API does not show when a credential password was changed. A password change by the attacker is therefore not visible.
- If the environment was already compromised when the first baseline was created, the baseline is wrong. The full review of the first baseline is the only protection against this.
