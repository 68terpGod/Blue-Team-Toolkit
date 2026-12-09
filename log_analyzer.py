import re
import argparse
import json
import sys
from collections import defaultdict
from datetime import datetime
from datetime import timedelta

FAILED_RE = re.compile(
    r"^(?P<ts>\w{3}\s+\d{1,2}\s\d{2}:\d{2}:\d{2})" #Timestamp
    r"\s+\S+\s+sshd\[\d+\]:\s+" #" web01 sshd[2211]: " host, process, brackets escaped with \
    r"Failed password for " #The literal words "Failed password for "
    r"(?P<invalid>invalid user )?" #optional: Present only when username doesn't exist
    r"(?P<user>\S+) " #username: any run of non-space characters
    r"from (?P<ip>\d{1,3}(?:\.\d{1,3}){3})" #IP: 1-3 digits, then three times "dot + 1-3 digits"
)
SUCCESS_RE = re.compile(
    r"^(?P<ts>\w{3}\s+\d{1,2}\s\d{2}:\d{2}:\d{2})"
    r"\s+\S+\s+sshd\[\d+\]:\s+"
    r"Accepted (?P<method>password|publickey) for "
    r"(?P<user>\S+) "
    r"from (?P<ip>\d{1,3}(?:\.\d{1,3}){3})"
)
YEAR = 2026

def time_stamp(timestamp: str, year: int = YEAR) -> datetime:
    """
    Turns an auth.log timestamp into a real datetime.

    auth.log timestamps leave out the year (e.g. "Dec  3 08:14:02"),
    so the year is added to the front before parsing.

    Args:
        timestamp (str): the timestamp text from a log line, e.g. "Dec  3 08:14:02"
        year (int): the year the log is from

    Returns:
        datetime: the full date and time, e.g. datetime(2026, 12, 3, 8, 14, 2)
    """
    full_timestamp = f"{year} {timestamp}"
    final_timestamp = datetime.strptime(full_timestamp, "%Y %b %d %H:%M:%S")
    return final_timestamp

def parse(file: str, year: int = YEAR) -> tuple[dict, list]:
    """
    Reads an auth.log file and collects failed and successful SSH logins.

    Args:
        file (str): path to the auth.log file
        year (int): the year to give the timestamps, since auth.log leaves it out

    Returns:
        tuple: (failures, successes)
            failures (dict): {ip: [(time, user, was_invalid), ...]} for each failed login
            successes (list): [(time, user, ip, method), ...] for each successful login
    """
    failures = defaultdict(list)
    successes = []
    with open(file, encoding="utf-8", errors="replace") as f:
        for line in f:
            if (m :=FAILED_RE.match(line)):
                time = time_stamp(m["ts"], year)
                was_invalid = bool(m["invalid"])
                failures[m["ip"]].append((time, m["user"], was_invalid))
            elif (m :=SUCCESS_RE.match(line)):
                time = time_stamp(m["ts"], year)
                successes.append((time, m["user"], m["ip"], m["method"]))
    return failures, successes

def time_window(times: list[datetime], window: timedelta) -> tuple[int, datetime, datetime]:
    """
    Finds the busiest stretch of failed logins using a sliding window.

    Moves a window along the sorted times: the right edge (end) moves
    forward one failure at a time, and the left edge (start) moves forward
    whenever the window gets wider than the time limit.

    Args:
        times (list[datetime]): failure times for one IP, sorted earliest first
        window (timedelta): the longest stretch of time to count together

    Returns:
        tuple: (best, best_first, best_last)
            best (int): the most failures inside any one window
            best_first (datetime): the first failure in that busiest window
            best_last (datetime): the last failure in that busiest window
    """
    start = 0
    best = 0
    best_first = best_last = times[0]
    for end in range(len(times)):
        while times[end] - times[start] > window:
            start += 1
        count = end - start + 1
        if count > best:
            best = count
            best_first = times[start]
            best_last = times[end]
    return best, best_first, best_last

def analyze(path: str, threshold = 5, window_length = 10, year = YEAR) -> dict:
    """
    Finds SSH brute-force and password-spraying attacks in an auth.log file.

    For each source IP, uses a sliding time window to find the busiest
    burst of failed logins. IPs that reach the threshold get an alert:
      - "brute force" if they tried fewer than 4 usernames
      - "password spraying" if they tried 4 or more
    An alert is raised from HIGH to CRITICAL if the same IP logged in
    successfully after its failures began (a likely compromise).

    Args:
        file (str): path to the auth.log file
        threshold (int): failures inside one window needed to raise an alert
        window_minutes (int): length of the sliding window, in minutes
        year (int): the year to give the timestamps, since auth.log leaves it out

    Returns:
        dict: a summary of the analysis
            failed_logins (int): total failed logins in the log
            successful_logins (int): total successful logins in the log
            threshold (str): the rule used, e.g. "5 failures in 10 min"
            alerts (list[dict]): one per flagged IP, CRITICAL first, each with
                ip (str), severity (str), total_failures (int),
                peak_failures_in_window (int), first_seen (str), last_seen (str),
                usernames_tried (list[str]), pattern (str), and
                successful_login_after (dict with time, user, method, or None)
    """
    failures, successes = parse(path, year)
    window = timedelta(minutes=window_length)
    alerts = []
    
    for ip, events in failures.items():
        times = sorted(t for t, user, invalid in events)
        peak, first, last = time_window(times, window)
        if peak < threshold:
            continue
        
        usernames = sorted({user for t, user, invalid in events})
        alert = {
            "ip": ip,
            "severity": "HIGH",
            "total_failures": len(events),
            "peak_failures_in_window": peak,
            "first_seen": first.isoformat(sep=" "),
            "last_seen": last.isoformat(sep=" "),
            "usernames_tried": usernames,
            "pattern": "password spraying" if len(usernames) >= 4 else "brute force",
            "successful_login_after": None,
        }
        First_failure = times[0]
        for s_time, s_user, s_ip, s_method, in successes:
            if s_ip == ip and s_time >= First_failure:
                alert["severity"] = "CRITICAL"
                alert["successful_login_after"] = {
                    "time": s_time.isoformat(sep=" "),
                    "user": s_user,
                    "method": s_method,
                }
                break
            
        alerts.append(alert)
    order = {"CRITICAL": 0, "HIGH": 1}
    alerts = sorted(alerts, key=lambda a: order[a["severity"]])
    return {
        "failed_logins": sum(len(events) for events in failures.values()),
        "successful_logins": len(successes),
        "threshold": f"{threshold} failures in {window_length} min",
        "alerts": alerts,
    }

def print_report(result: dict):
    """
    Prints the results of analyze() as a readable report.

    Args:
        result (dict): the summary dictionary returned by analyze()

    Returns:
        None. Prints the totals, then each alert with a recommended action.
        CRITICAL alerts (an attacker who logged in) are flagged with "!!".
    """
    print("=" * 60)                                              
    print(" SSH Authentication Log Report")                      
    print("=" * 60)
    print(f" Failed logins:      {result['failed_logins']}")     
    print(f" Successful logins:  {result['successful_logins']}")
    print(f" Alert threshold:    {result['threshold']}")
    print("-" * 60)                                              

    if not result["alerts"]:                                     
        print(" No suspicious activity found.")
        return                                                   

    for alert in result["alerts"]:                               # one block per flagged IP
        print(f" [{alert['severity']}] {alert['ip']} - {alert['pattern']}")
        print(f"   Failures: {alert['total_failures']} total, "
              f"{alert['peak_failures_in_window']} at peak")     
        print(f"   Window:   {alert['first_seen']} -> {alert['last_seen']}")
        users = alert["usernames_tried"]
        print(f"   Users tried ({len(users)}): {', '.join(users)}")   # "admin, root, ubuntu"

        s = alert["successful_login_after"]                      
        if s is not None:                                        # the attacker got in
            print(f"   !! SUCCESSFUL LOGIN as '{s['user']}' at {s['time']} "
                  f"({s['method']}) - possible compromise")
            print("   Recommended: disable the account, end its sessions, "
                  "block the IP, begin incident response.")
        else:                                                    # attack, but no success
            print("   Recommended: block the IP (firewall/fail2ban); "
                  "confirm MFA or key-only SSH.")
        print()                                                  # blank line between alerts
    
    
def main():
    """
    Runs the log analyzer from the command line.

    Reads an auth.log file, finds brute-force and password-spraying attacks,
    and prints a report, or JSON with --json for other tools to read.

    Command-line options:
        logfile (str): path to the auth.log file (required)
        --threshold (int): failures in one window needed to raise an alert (default 5)
        --window (int): length of the sliding window in minutes (default 10)
        --year (int): the year of the log, since auth.log leaves it out (default YEAR)
        --json: print the results as JSON instead of a report
    """
    parser = argparse.ArgumentParser(
        description="Detect SSH brute-force and password-spraying attacks in auth.log")
    parser.add_argument("logfile", help="path to an auth.log file")               # required, no dash
    parser.add_argument("--threshold", type=int, default=5,                        # "5" typed in the terminal becomes the number 5
                        help="failures in one window needed to raise an alert (default: %(default)s)")
    parser.add_argument("--window", type=int, default=10,
                        help="time window in minutes (default: %(default)s)")
    parser.add_argument("--year", type=int, default=YEAR,
                        help="year of the log, since auth.log leaves it out (default: %(default)s)")
    parser.add_argument("--json", action="store_true",                             # a switch: True if typed, False if not
                        help="print JSON instead of a report")
    args = parser.parse_args()                                                     # read what the user typed

    try:
        result = analyze(args.logfile, args.threshold, args.window, args.year)    # run the whole analysis
    except FileNotFoundError:                                                      # the log file doesn't exist
        sys.exit(f"Error: file not found: {args.logfile}")                         # clear message instead of a traceback

    if args.json:
        print(json.dumps(result, indent=2))                                        # machine-readable output
    else:
        print_report(result)                                                       # human-readable report


if __name__ == "__main__":
    main()
    