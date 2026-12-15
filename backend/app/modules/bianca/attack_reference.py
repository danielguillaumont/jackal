"""MITRE ATT&CK reference metadata (technique name + primary tactic) for techniques that appear in
the M8 attack chains but not in the M5 detection catalog. Public reference data from
attack.mitre.org, used only to place the techniques on the coverage heatmap.
"""

from __future__ import annotations

ATTACK_REFERENCE: dict[str, tuple[str, str]] = {
    "T1557": ("Adversary-in-the-Middle", "credential-access"),
    "T1550.004": ("Use Alternate Authentication Material: Web Session Cookie", "defense-evasion"),
    "T1539": ("Steal Web Session Cookie", "credential-access"),
    "T1528": ("Steal Application Access Token", "credential-access"),
    "T1078.004": ("Valid Accounts: Cloud Accounts", "initial-access"),
    "T1114.002": ("Email Collection: Remote Email Collection", "collection"),
    "T1098.005": ("Account Manipulation: Device Registration", "persistence"),
    "T1110.003": ("Brute Force: Password Spraying", "credential-access"),
    "T1621": ("Multi-Factor Authentication Request Generation", "credential-access"),
}
