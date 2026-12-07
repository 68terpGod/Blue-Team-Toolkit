import string
import math

def return_passwords(path: str) -> set[str]:
    """
    Turns passwords from a file into a set, all lowercase,
    with blank lines skipped
    
    Args:
        path (str): the path to the file we are reading from
        
    Returns: 
        password_set (set): a set of the passwords gathered from the file in lowercase
    """
    with open(path, "r", encoding="utf-8", errors="ingore") as file:
        password_set = set(line.strip().lower() for line in file if line.strip())
    return password_set

def estimate_entropy(password: str) -> float:
    """
    Takes a password and returns how hard it would be to brute-force,
    measured in bits
    
    Args:
        password (str): the password we are checking
        
    Returns:
        entropy (float): the rating of difficulty to brute force this password,
                        rounded to one decimal place
    """
    
    pool_size = 0
    
    if any(char in string.ascii_lowercase for char in password):
        pool_size += 26
    if any(char in string.ascii_uppercase for char in password):
        pool_size += 26
    if any(char in string.digits for char in password):
        pool_size += 10
    if any(char in string.punctuation for char in password):
        pool_size += 33
    if pool_size == 0: return 0 # returns 0 for an empty password
    entropy = round(len(password) * math.log2(pool_size), 1) # calculates entropy, rounded to 1 decimal place
    return entropy
    
            

