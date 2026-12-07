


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

words = return_passwords("sample_data/common_passwords.txt")
print(len(words))            # should be 50
print("password" in words)   # True
print("Password" in words)   # False: the set is lowercase, so lowercase the password before checking



