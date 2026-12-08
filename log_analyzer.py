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
                failures[m["ip"]].append((time, [m["user"]], was_invalid))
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

    
    