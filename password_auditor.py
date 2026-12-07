


def return_passwords(path: str):
    """
    Turns passwords from a file into a set, all lowercase,
    with blank lines skipped
    
    Args:
        path (str): the path to the file we are reading from
        
    Returns: 
        password_set (set): a set of the passwords gathered from the file in lowercase"""
    with open(path, "r") as file:
        password_set = set(line.strip().lower() for line in file if line.strip())
    return password_set


