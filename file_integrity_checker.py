import hashlib
import json
import os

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

def hash_directory(root):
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

def save_baseline(hashes, path):
    with open(path, "w") as f:
        json.dump(hashes, f, indent = 2)
        
def load_baseline(path):
    with open(path, "r") as f:
        return json.load(f)
    
hashes = hash_directory("sample_data/monitored")
save_baseline(hashes, "baseline.json")

loaded = load_baseline("baseline.json")
print(loaded)
print("Match:", loaded == hashes)