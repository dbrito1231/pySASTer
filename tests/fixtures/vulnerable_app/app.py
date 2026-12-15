"""INTENTIONALLY VULNERABLE test fixture for pysaster. Do not use this code."""

import hashlib
import subprocess
from wsgiref.handlers import read_environ

# Public example key from the AWS documentation, not a real credential (detect-secrets: "AWS Access Key").
AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"


def run_command(command):
    # Bandit B602: subprocess call with shell=True.
    return subprocess.run(command, shell=True)


def weak_hash(data):
    # Opengrep rule id ends with "rules.lang.security.insecure-hash-algorithm-md5" (hashlib.md5).
    return hashlib.md5(data).hexdigest()


def handle_request():
    # Pysa rule 5001 (shell injection): request data flows into subprocess.getoutput.
    # Deliberately unannotated: pysaster runs Pysa with check-unannotated-defs enabled.
    query = read_environ()["QUERY_STRING"]
    return subprocess.getoutput(query)
