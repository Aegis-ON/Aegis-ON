"""Send a bundled fictional Conpot/Suricata batch to a local Aegis-ON server."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import sys
import urllib.error

from collect_synthetic import post


FIXTURE = Path(__file__).resolve().parent.parent / 'data' / 'deception_demo.json'


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--port', type=int, default=8000)
    parser.add_argument('--collector-id', default='ot-decoy-demo')
    args = parser.parse_args()
    if not 1 <= args.port <= 65535 or not re.fullmatch(r'[A-Za-z0-9_-]{1,64}', args.collector_id):
        parser.error('invalid port or collector identifier')
    token = os.environ.get('AEGIS_COLLECTOR_TOKEN', '')
    if not token:
        print('AEGIS_COLLECTOR_TOKEN is required.', file=sys.stderr)
        return 2
    try:
        payload = json.loads(FIXTURE.read_text(encoding='utf-8'))
        result = post(args.port, '/api/v1/ingest/deception', payload, token, {
            'X-Collector-ID': args.collector_id,
            'Idempotency-Key': 'deception-demo-v1',
        })
        if not result.get('analysis_id') or not isinstance(result.get('summary'), dict):
            raise ValueError('missing acknowledgement')
        summary = result['summary']
        print('Fictional OT decoy batch acknowledged on loopback.')
        print(f"processed={summary.get('processed', 0)}, duplicate={summary.get('duplicate', 0)}, replayed={result.get('replayed', False)}")
        return 0
    except urllib.error.HTTPError as exc:
        print(f'Local deception batch failed (HTTP {exc.code}).', file=sys.stderr)
    except (OSError, KeyError, ValueError, urllib.error.URLError):
        print('Local deception demo could not read the fixture or connect to the server.', file=sys.stderr)
    return 1


if __name__ == '__main__':
    raise SystemExit(main())
