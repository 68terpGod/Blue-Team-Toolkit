# Blue-Team-Toolkit
Beginner defensive security tools written using Python. Built while studying for CompTia Security+ (SY0-701)
| Tool | Status | What it does |
|---|---|---|
| [File Integrity Checker](file_integrity_checker.py) | ✅ Complete | Detects modified, added, and deleted files using SHA-256 baselines |
| Password Auditor | 🚧 In progress | Scores password strength and checks against common/leaked passwords |
| Log Analyzer | 📋 Planned | Detects SSH brute-force and password-spraying attacks in auth logs |

## File Integrity Checker 

A simple **file integrity monitor (FIM)**, the same idea behind tools like Tripwire and Wazuh.

1. **`baseline`** hashes every file in a folder with SHA-256 and saves the results as a known-good snapshot.
2. **`check`** hashes the folder again, compares it with the snapshot, and reports any file that was **modified, added, or deleted**.

Making the smallest change to a file's contents completely changes the hash, so any change will be detected

### Usage

Only requires Python 3.9+. Nothing else required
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

## Security+ Concepts Applied

 Concept | Where it shows up |
---|---|
 Integrity (CIA triad) | Detecting unauthorized changes to files |
 Hashing (SHA-256 vs. MD5) | Fingerprinting each file; MD5 avoided because of known collisions |
 Baselines / secure configuration | The trusted snapshot every check compares against |
 Indicators of compromise | Changed configs, new hidden files, deleted backups |
 Change management | Every detected change should match an approved change |

## What I Learned So Far

Building file_integrity_checker.py made hashing really click for me. Seeing a single added space change the entire hash proved how useful hashing is for the integrity of a file/information. I also learned that small details can make all of the difference in a project. My first compare function checked whether the entire dictionary was different instead of each file's hash. This made every file show up as "modified" whenever there was a change. Testing with different inputs is what helped me catch the error. 


## Roadmap
- [x] File integrity checker
- [ ] Password auditor
- [ ] Log analyzer
- [ ] Unit tests
- [ ] Protect the baseline file from tampering (e.g. an HMAC signature)

---

*All sample data is fictional and for demonstration only.*
