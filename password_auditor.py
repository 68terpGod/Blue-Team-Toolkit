import string
import math
import re
LEET_MAP = str.maketrans({"@": "a","4": "a", "3": "e", "1": "i", "!": "i", "0": "o", "5": "s", "$": "s", "7": "t"}) #Undoes special character swaps that attackers usually guess
MIN_LENGTH = 12 #Minimum length for  apassword to be considered "secure"
SEQUENCES = ["0123456789", "qwertyuiop", "asdfghjkl", "zxcvbnm", "abcdefghijklmnopqrstuvwxyz"] #Commonly used sequences in passwords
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
    
def audit(password: str, words: set[str]) -> dict:
    """
    Audits a password's strength and checks it for common weaknesses.

    Runs three kinds of checks:
      - Dictionary: is it a common password, including versions with
        character swaps (P@ssw0rd) or characters added at the end (summer2026!)?
      - Patterns: is it too short, does it repeat a character 3+ times,
        or does it contain a predictable sequence (1234, abcd, qwer)?
      - Entropy: roughly how hard it would be to brute-force, in bits.

    Args:
        password (str): the password to audit
        words (set[str]): common passwords, all lowercase, from load_wordlist

    Returns:
        dict: the results of the audit
            length (int): number of characters in the password
            entropy (float): estimated entropy in bits, rounded to one decimal place
            rating (str): "WEAK", "FAIR", "STRONG", or "VERY STRONG"
            findings (list[str]): problems found; empty if none
    """
    findings = [] #This is what will be returned
    password_lower = password.lower() #We want the password to match those in the database
    on_common_list = False
    password_char_swap = password_lower.translate(LEET_MAP)
    password_cut_extra = re.sub(r"[\d\W_]+$", "", password_lower) #Taking added special characters(or numbers) off of the end
    password_cut_extra = password_cut_extra.translate(LEET_MAP)
    if password_lower in words: #Checking if the raw password has any matches in the database
        findings.append("common password")
        on_common_list = True
    elif password_char_swap in words: #Checking if normal character swaps make the password match any in the database
        findings.append("common password with character swaps")
        on_common_list = True
    elif password_cut_extra in words and len(password_cut_extra) >= 4: #Checking if taking away extra special characters/numbers reveals a common password
        findings.append("common password with characters added at the end")
        on_common_list = True
    if len(password) < MIN_LENGTH: #Lets the user know if their password is too short, and at risk because of it
        findings.append(f"password is shorter than {MIN_LENGTH} characters ({len(password)})")
    if re.search(r"(.)\1\1", password): #Checks for 3 repeating characters in a row
        findings.append("repeated characters")
    sequence_found = sequence_helper(password)
    if sequence_found is not None: #Checks if there was a common sequence in the password
        findings.append(f"contains a predictable sequence ('{sequence_found}')")
    entropy = estimate_entropy(password)
    if entropy < 40 or on_common_list:
        rating = "WEAK"
    elif entropy < 60 or not findings:
        rating = "FAIR"
    elif entropy < 80:
        rating = "STRONG"
    else: rating = "VERY STRONG"
    found = {"length": len(password), "entropy": entropy, "rating": rating, "findings": findings}
    return found
    
def sequence_helper(password):
    lowered = password.lower()
    for seq in SEQUENCES:  
        for s in (seq, seq[::-1]):#Iterates through both forwards and reverse versions of the string
            for i in range(len(seq) - 3):
                piece = seq[i:i + 4]
                if piece in lowered:
                    return piece
    return None


            
            

