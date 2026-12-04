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
    
    for folder, subfolders, filenames in os.walk(root):
        print(folder, filenames)
    
    hash_directory("sample_data/monitored")
    
    