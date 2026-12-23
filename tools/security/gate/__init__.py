"""Preventive security gate (A-24a-R3; doc 45). pdr: security-relevant

Stages SG0-SG5 (named SG, not G, to avoid confusion with the authorization gates G-xx of
docs/05-approvals.md): SG0 acquisition and integrity, SG1 static inspection before build, SG2
controlled build, SG3 final image evaluation without execution, SG4 verifiable approval, SG5 check
immediately before execution. Standard library only; no cloud SDK; provider-neutral.
"""

CONTRACT = "pdr.security-gate/1.0"          # record schema version (contract)
IMPLEMENTATION_VERSION = "1.15.0"           # this code
STAGES = ("SG0", "SG1", "SG2", "SG3", "SG4", "SG5")
