# Blue-Team-Toolkit

Beginner defensive security tools written in Python, built while studying for CompTIA Security+ (SY0-701). No external libraries: everything uses Python's standard library.

| Tool | Status | What it does |
|---|---|---|
| [File Integrity Checker](file_integrity_checker.py) | ✅ Complete | Detects modified, added, and deleted files using SHA-256 baselines |
| [Password Auditor](password_auditor.py) | ✅ Complete | Scores password strength and checks against common/leaked passwords |
| [Log Analyzer](log_analyzer.py) | ✅ Complete | Detects SSH brute-force and password-spraying attacks in auth logs |

**Requirements:** Python 3.10 or newer. Nothing to install.

---

## File Integrity Checker

A simple **file integrity monitor (FIM)**, the same idea behind tools like Tripwire and Wazuh.

1. **`baseline`** hashes every file in a folder with SHA-256 and saves the results as a known-good snapshot.
2. **`check`** hashes the folder again, compares it with the snapshot, and reports any file that was **modified, added, or deleted**.

Making the smallest change to a file's contents completely changes the hash, so any change will be detected.

### Usage

```bash
# Create a known-good snapshot
python file_integrity_checker.py baseline sample_data/monitored

# Later: check the folder for changes
python file_integrity_checker.py check sample_data/monitored

# Use a custom baseline file name
python file_integrity_checker.py baseline sample_data/monitored -o my_baseline.json
python file_integrity_checker.py check sample_data/monitored -b my_baseline.json
```

### Example: detecting a simulated attack

I took a baseline, then simulated what an attacker might do after breaking in:
- **re-enabled root login** in `sshd_config` (weakening security)
- **deleted** the backup script (hurting recovery)
- **dropped a hidden file** (a possible backdoor)

```
$ python file_integrity_checker.py check sample_data/monitored
[MODIFIED]: sshd_config
[ADDED]: .hidden_shell
[DELETED]: backup.sh
ALERT: 3 change(s) detected. Verify that they were authorized
```

The tool exits with code **0** when nothing changed and **1** when changes are found. A scheduler (Windows Task Scheduler or cron) can run it automatically and raise an alert whenever the result is 1.

### How it works
- Files are read in **binary mode** and in **64 KB chunks**, so the hash matches the exact bytes and large files don't fill memory.
- File paths are stored **relative** to the scanned folder, so the baseline still matches if the folder is moved.
- **Set operations** find added files (new − old), deleted files (old − new), and modified files (in both, but with different hashes).

---

## Password Auditor

Rates a password from **WEAK** to **VERY STRONG** by estimating its entropy and checking it for the weaknesses that password-cracking tools try first.

- **Entropy:** length × log₂(character pool size), an estimate of how hard the password is to brute-force
- **Dictionary checks:** common passwords, including disguised versions with character swaps (`P@ssw0rd`) or characters added to the end (`summer2026!`)
- **Pattern checks:** too short, the same character 3+ times in a row, and predictable sequences like `1234`, `abcd`, or `qwer` (forwards or backwards)

### Usage

```bash
# Audit one password (typing is hidden and nothing is printed back)
python password_auditor.py

# Audit a file of TEST passwords (each one is masked in the output)
python password_auditor.py --file sample_data/test_passwords.txt

# Check against a bigger common-password list
python password_auditor.py --wordlist path/to/wordlist.txt
```

### Example

```
$ python password_auditor.py --file sample_data/test_passwords.txt
Password: P******d
Rating: WEAK
Length: 8. Entropy: 52.6
 - common password with character swaps
 - password is shorter than 12 characters (8)
Use a passphrase of 4+ random words (15+ characters) or a password manager, and turn on MFA

Password: T*********3
Rating: FAIR
Length: 11. Entropy: 72.3
 - password is shorter than 12 characters (11)
Use a passphrase of 4+ random words (15+ characters) or a password manager, and turn on MFA

Password: c**************************e
Rating: VERY STRONG
Length: 28. Entropy: 164.7
```

`P@ssw0rd` *looks* complex and scores higher entropy than `password`, but attack tools try character swaps automatically, so it's rated WEAK. Meanwhile `correct-horse-battery-staple`, which uses only lowercase letters and hyphens, rates VERY STRONG. **Length beats complexity**, which matches current NIST password guidance.

### How it works
- Input uses **`getpass`**, so the password never appears on screen, and file results are **masked** (`p******d`) so the report can't leak them.
- Common passwords are loaded into a **set**, so each lookup is nearly instant even with millions of entries.
- A **translation table** undoes leetspeak swaps, and a **regex** strips digits and symbols off the end before checking the list again.

---

## Log Analyzer

Reads a Linux SSH authentication log (`auth.log`) and finds attacks hidden among normal activity:

- **Brute force:** many failed logins from one IP, against a few accounts
- **Password spraying:** failed logins from one IP across many different accounts
- **Likely compromise:** an attacking IP that then **logs in successfully** is escalated to **CRITICAL**

### Usage

```bash
# Human-readable report
python log_analyzer.py sample_data/auth.log --year 2026

# JSON output for other tools (a SIEM, an alerting script)
python log_analyzer.py sample_data/auth.log --year 2026 --json

# Tune the detection rule
python log_analyzer.py sample_data/auth.log --year 2026 --threshold 3 --window 120
```

### Example

```
$ python log_analyzer.py sample_data/auth.log --year 2026
============================================================
 SSH Authentication Log Report
============================================================
 Failed logins:      33
 Successful logins:  6
 Alert threshold:    5 failures in 10 min
------------------------------------------------------------
 [CRITICAL] 203.0.113.45 - brute force
   Failures: 18 total, 18 at peak
   Window:   2026-12-03 08:14:00 -> 2026-12-03 08:16:28
   Users tried (3): admin, root, ubuntu
   !! SUCCESSFUL LOGIN as 'admin' at 2026-12-03 08:16:40 (password) - possible compromise
   Recommended: disable the account, end its sessions, block the IP, begin incident response.

 [HIGH] 192.0.2.99 - password spraying
   Failures: 10 total, 10 at peak
   Window:   2026-12-03 11:02:00 -> 2026-12-03 11:02:36
   Users tried (10): deploy, ftp, git, guest, oracle, pi, postgres, support, test, user
   Recommended: block the IP (firewall/fail2ban); confirm MFA or key-only SSH.
```

The sample log also contains activity that should **not** alert: an employee who mistyped their password once, and a slow attacker (`198.51.100.7`) who made 4 attempts over 2 hours. With the default settings the slow attacker is missed. Running with `--window 120 --threshold 3` catches it, but on a real server those settings would also flag more innocent users. Tuning detection is a trade-off between **false positives and false negatives**.

### How it works
- **Regular expressions** with named groups pull the timestamp, username, and IP out of each line. Unrelated lines (like CRON jobs) are ignored.
- A **sliding time window** (two pointers over the sorted failure times) finds each IP's busiest burst, so fast attacks stand out from slow, scattered mistakes.
- **Correlation:** failures followed by a success from the same IP is the signal that matters. On their own, a failed login is noise and a successful login is normal. This is the core idea behind SIEM detection rules.

---

## Security+ Concepts Applied

| Concept | Where it shows up |
|---|---|
| Integrity (CIA triad) | File integrity checker: detecting unauthorized changes |
| Hashing (SHA-256 vs. MD5) | Fingerprinting each file; MD5 avoided because of known collisions |
| Baselines / secure configuration | The trusted snapshot every integrity check compares against |
| Password attacks | Dictionary attacks, leetspeak rules, brute force, password spraying |
| Authentication best practices | Length over complexity, passphrases, MFA, key-only SSH |
| Indicators of compromise | Changed configs, hidden files, bursts of failed logins, a login after an attack |
| Log analysis and SIEM correlation | Linking failed and successful logins from the same IP |
| Alert tuning | Thresholds and time windows: false positives vs. false negatives |
| Incident response | Recommended actions for HIGH vs. CRITICAL alerts |
| Change management | Every detected file change should match an approved change |

## What I Learned

**File integrity checker:** Building file_integrity_checker.py made hashing really click for me. Seeing a single added space change the entire hash proved how useful hashing is for the integrity of a file/information. I also learned that small details can make all of the difference in a project. My first compare function checked whether the entire dictionary was different instead of each file's hash. This made every file show up as "modified" whenever there was a change. Testing with different inputs is what helped me catch the error.

**Password auditor:**
Creating the password auditor solidified how important confidentiality is especially dealing with login information. I learned what making a password longer is more important than giving it more complexity. Example: "P@ssw0rd" has more entropy than "password", but they are both just as weak. 

**Log analyzer:**
Through building the log analyzer (log_analyzer.py), I learned how analysts use piles if basically unreadable text into real security alerts. One failed login is no big deal, but a group of failed logins at once from the same IP before a successful login is very suspicious. This correlation is the core idea behind SIEM rules. The sliding window algorithm was hard to wrap my head around; assigning the right positions to index through the time window and pulling these times from the timedelta objects. I was also reminded how unforgiving REGEX is. One "|" instead of a "/" caused the entire matching alorithm to match to nothing at all.

## Roadmap
- [x] File integrity checker
- [x] Password auditor
- [x] Log analyzer
- [ ] Unit tests for all three tools
- [ ] Protect the baseline file from tampering (e.g. an HMAC signature)
- [ ] Check passwords against the Have I Been Pwned API using k-anonymity
- [ ] Parse Windows logon events (Event IDs 4625 and 4624)

---

*All sample data is fictional and for demonstration only. IP addresses in the sample log come from ranges reserved for documentation (RFC 5737).*
