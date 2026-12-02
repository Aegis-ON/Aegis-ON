"""Identify EVE alerts against the pinned ThreatDefence Suricata release."""
from functools import lru_cache
import hashlib
import os
from pathlib import Path
import re

VERSION = 'v2.12.0'
SHA256 = 'b19a06ae5156ceaf49af11994786e7fefcd153ecf421dd42172dbc4b3d2945b7'


@lru_cache(maxsize=1)
def _catalogue(path):
    with Path(path).open('rb') as stream:
        data = stream.read(1024 * 1024)
    if hashlib.sha256(data).hexdigest() != SHA256:
        raise ValueError('invalid ruleset digest')
    rules = set()
    for line in data.decode().splitlines():
        if line.startswith('alert '):
            message = re.search(r'\bmsg:"([^"]+)";', line)
            sid = re.search(r'\bsid:(\d+);', line)
            if message and sid:
                rules.add((int(sid[1]), message[1]))
    return rules


def matches_release(sid, message):
    path = os.getenv('AEGIS_THREATDEFENCE_RULES')
    if not path:
        return False
    try:
        return (sid, message) in _catalogue(path)
    except (OSError, ValueError):
        return False
