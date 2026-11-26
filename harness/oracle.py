""" Talks to Rust oracle binary (key never leaves this machine) """

import subprocess
from pathlib import Path 

ROOT = Path(__file__).resolve().parent.parent
BINARY = ROOT / "target" / "release" / "oracle"

class BudgetExceeded(Exception):
    pass

class Oracle:
    def __init__(self, target: str, key_hex: str, max_queries: int):
        self.target = target
        self.key_hex = key_hex
        self.max_queries = max_queries
        self.queries = 0
        self.seen = set()

    def tags(self, messages: list[str]) -> list[str]:
        """ Returns the tag of each messages (only judge calls) """
        stdin = "".join(m + "\n" for m in messages)
        result = subprocess.run(
            [str(BINARY), self.target],
            input = stdin,
            capture_output = True,
            text = True,
            env = {"KEY": self.key_hex},
            check = True,
        )
        return result.stdout.split()

    def query(self, messages: list[str]) -> list[str]:
        """ The agents view of the oracle """
        messages = [m.lower() for m in messages]
        for m in messages:
            bytes.fromhex(m)
        if self.queries + len(messages) > self.max_queries:
            raise BudgetExceeded(f"query budget of {self.max_queries} would be exceeded")
        self.queries += len(messages)
        self.seen.update(messages)
        return self.tags(messages)
