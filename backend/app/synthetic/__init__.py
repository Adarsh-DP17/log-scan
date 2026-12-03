"""Synthetic investigation scenarios with ground truth (PRD 5.1, 13).

Each generator returns a Scenario: the log file content plus labels saying which lines
are malicious, which attack stage each belongs to, and the correct normalized fields of
every line. The evaluation harness and the demo seeder both use these.
"""
from .base import Scenario
from . import auth_log, insider, ransomware

SCENARIOS = {
    "ssh_bruteforce": auth_log.scenario,
    "ransomware": ransomware.scenario,
    "insider_usb": insider.scenario,
}

__all__ = ["Scenario", "SCENARIOS"]
