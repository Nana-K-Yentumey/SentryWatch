"""
Which ATT&CK techniques each content rule is meant to detect.

The rule files don't record ATT&CK IDs yet, so this table is the
evaluator's reading of each rule's name and description. An alert only
counts as detecting an attack when its rule maps to the attack's
technique. Rules missing from the table (policy checks such as cleartext
protocols) detect no technique, so every alert they raise is a false
positive in the scores.
"""

RULE_TECHNIQUES: dict[str, tuple[str, ...]] = {
    "ICMP Ping Sweep": ("T1018",),
    "TCP SYN Scan Detection": ("T1046",),
    "Nmap Service Detection": ("T1046",),
    "SSH Brute Force Attempt": ("T1110",),
    "FTP Login Attempt": ("T1110",),
    "SQL Injection Attempt": ("T1190",),
    "XSS Attempt Detection": ("T1190",),
    "Directory Traversal Attempt": ("T1190",),
    "Shell Command Injection": ("T1190",),
    "Reverse Shell Detection": ("T1059",),
    "SMB Connection Attempt": ("T1021.002",),
    "RDP Connection Attempt": ("T1021.001",),
    "DNS Zone Transfer": ("T1590.002",),
}


def techniques_overlap(rule_ids: tuple[str, ...], episode_ids: tuple[str, ...]) -> bool:
    """
    Whether a rule's techniques cover an episode's.

    Two IDs match when they share a parent technique, so a rule for T1110
    (Brute Force) matches an episode of T1110.001 (Password Guessing).
    """
    rule_parents = {technique.split(".")[0] for technique in rule_ids}
    return any(technique.split(".")[0] in rule_parents for technique in episode_ids)
