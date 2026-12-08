import hashlib
import json
import os
import argparse
import sys

def sha256_file(path: str) -> str:
    """Convert a file into hash using the SHA-256 algorithm
    
    Args:
        path (str): name of the file being hashed
    
    Returns: 
        A hashed version of the file inputted
    """
    
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()

def hash_directory(root: str) -> dict[str, str]:
    """Hashes an entire folder
    
    Args:
        root (str): name of the folder you want to hash
        
    Returns:
        dictionary of {file name: hash(of the file)} for each file in the folder
    """
    
    hashes = {}
    for folder, subfolders, filenames in os.walk(root):
        for name in filenames:
            full_path = os.path.join(folder, name)
            short_name = os.path.relpath(full_path, root)
            hashes[short_name] = sha256_file(full_path)
    return hashes

def save_baseline(hashes: dict[str, str], path: str):
    """writes a dictionary into a json file
    
    Args:
        hashes (dict): a dict of files in a folder {file: hash}
        path (str): Name of the file
    """
    with open(path, "w") as f:
        json.dump(hashes, f, indent = 2)
        
def load_baseline(path: str) -> dict[str, str]:
    """Reads the json file
    
    Args: 
        path (str): name of the file to be read
        
    Returns:
        dict[str, str]: {file name: hash} contents of the file, along with the hash of the file
    """
    with open(path, "r") as f:
        return json.load(f)
    
def compare(baseline: dict[str, str], current: dict[str, str]) -> dict[str, list[str]]:
    """Compares a saved baseline with a fresh scan of the folder
    
    Args: 
        baseline (dict): {file name: hash} file contents of the original folder
        current (dict): {file name: hash} file contents of the updated folder
        
    Returns:
        dict with lists of "modified", "added", and "deleted" file names
    """
    base = set(baseline)
    cur = set(current)
    added = sorted(cur - base) #Shows the files added compared to the original
    deleted = sorted(base - cur) #Shows the files deleted compare to the original
    modified = [] #Files that have been modified
    for name in base & cur:
        if baseline[name] != current[name]:
            modified.append(name)
    modified.sort() #Sorting by name to make sure the return is the same every time
    return {"modified": modified, "added": added, "deleted": deleted}
    
def baseline_command(args: argparse.Namespace):
    """Creates a baseline. A snapshot of every file's hash in a folder
    
    Args: 
        args (argparse.Namespace): what the user typed on the command line
            args.directory (str): the folder to take a snapshot of
            args.output (str): the JSON file to save the baseline to
            
    Returns: 
        None. Saves the baseline to a file and creates a confirmation
    """
    
    hashes = hash_directory(args.directory)
    save_baseline(hashes, args.output)
    print(f"Baseline saved: {len(hashes)} files hashed -> {args.output}")
    
def check_command(args: argparse.Namespace) -> int:
    """Checks a folder against a saved baseline and reports any changes
    
    Args: 
        args (argparse.Namespace): what the user typed on the command line
            args.directory (str): the folder to check
            args.baseline (str): the baseline JSON file to compare against
            
    Returns: 
        int: exit code. 0 if nothing changed, 1 if any file was changed, added or deleted
    """
    
    baseline = load_baseline(args.baseline)
    current = hash_directory(args.directory)
    changes = compare(baseline, current)
    total = len(changes["modified"]) + len(changes["added"]) + len(changes["deleted"])
    if total == 0: 
        print("Nothing has changed")
        return 0
    for name in changes["modified"]:
        print(f"[MODIFIED]: {name}")
    for name in changes["added"]:
        print(f"[ADDED]: {name}")
    for name in changes["deleted"]:
        print(f"[DELETED]: {name}")
    print(f"ALERT: {total} change(s) detected. Verify that they were authorized")
    return 1
    
def main():
    """
    Runs the file integrity checker from the command line.

    Commands:
        baseline DIRECTORY [-o OUTPUT]
            Hashes every file in DIRECTORY with SHA-256 and saves the
            results as a known-good snapshot (default: baseline.json).

        check DIRECTORY [-b BASELINE]
            Hashes DIRECTORY again, compares it with the saved snapshot
            (default: baseline.json), and reports files that were
            modified, added, or deleted.

    Exits with code 0 if nothing changed, or 1 if any change was found,
    so the check can be scheduled (Task Scheduler or cron) to raise alerts.
    """
    parser = argparse.ArgumentParser(description = "Simple file integrity monitor (SHA-256)")
    sub = parser.add_subparsers(dest = "command", required = True)
    
    #baseline_command
    b = sub.add_parser("baseline", help = "create a known-good snapshot")
    b.add_argument("directory")
    b.add_argument("-o", "--output", default = "baseline.json")
    b.set_defaults(func = baseline_command) #Sets baseline_command as the default function for the "baseline" command
    
    #check_command
    c = sub.add_parser("check", help = "compare the folder against the snapshot")
    c.add_argument("directory")
    c.add_argument("-b", "--baseline", default = "baseline.json")
    c.set_defaults(func = check_command)
    
    args = parser.parse_args()
    result = args.func(args)
    sys.exit(result or 0)
    
    
if __name__ == "__main__":
    main()