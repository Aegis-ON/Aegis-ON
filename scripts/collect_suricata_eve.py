"""Send allowlisted Suricata EVE alerts to a local Aegis-ON server."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import urllib.error

from collect_synthetic import post


IDENTIFIER = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$')
COLLECTOR_ID = re.compile(r'^[A-Za-z0-9_-]{1,64}$')
MAX_LINE_BYTES = 2 * 1024 * 1024
MAX_LINES = 100_000


def _event_id(fields: list[object]) -> str:
    content = json.dumps(fields, ensure_ascii=True, separators=(',', ':'), allow_nan=False).encode('utf-8')
    return 'suri-' + hashlib.sha256(content).hexdigest()[:32]


def eve_alert(record: dict, sensor_id: str) -> dict | None:
    if not isinstance(record, dict) or record.get('event_type') != 'alert':
        return None
    alert = record.get('alert')
    if not isinstance(alert, dict):
        raise ValueError('EVE alert is missing its alert object')
    fields = [record.get('timestamp'), record.get('flow_id'), record.get('src_ip'),
              record.get('src_port'), record.get('dest_ip'), record.get('dest_port'),
              record.get('proto'), alert.get('signature_id'), alert.get('signature'),
              alert.get('severity')]
    event_id = _event_id(fields)
    event = {
        'event_id': event_id,
        'timestamp': record.get('timestamp'),
        'sensor_id': sensor_id,
        'source_type': 'suricata',
        'event_type': 'alert',
        'source_ip': record.get('src_ip'),
        'destination_ip': record.get('dest_ip'),
        'destination_port': record.get('dest_port'),
        'protocol': record.get('proto'),
        'signature_id': alert.get('signature_id'),
        'signature': alert.get('signature'),
        'severity': alert.get('severity'),
    }
    if type(record.get('src_port')) is int:
        event['source_port'] = record['src_port']
    if isinstance(record.get('app_proto'), str) and record['app_proto']:
        event['service'] = record['app_proto']
    return event


def _load_alerts(path: Path, sensor_id: str, limit: int) -> list[dict]:
    events, seen = [], set()
    with path.open('rb') as stream:
        for line_number, raw in enumerate(stream, start=1):
            if line_number > MAX_LINES:
                raise ValueError('EVE file exceeds the line limit')
            if len(raw) > MAX_LINE_BYTES:
                raise ValueError('EVE line exceeds the size limit')
            if not raw.strip():
                continue
            try:
                record = json.loads(raw.decode('utf-8'), parse_constant=lambda _: (_ for _ in ()).throw(ValueError()))
            except (UnicodeDecodeError, ValueError, RecursionError):
                raise ValueError('EVE file contains an invalid JSON line') from None
            event = eve_alert(record, sensor_id)
            if event is None or event['event_id'] in seen:
                continue
            seen.add(event['event_id'])
            events.append(event)
            if len(events) >= limit:
                break
    if not events:
        raise ValueError('EVE file contains no alert events')
    return events


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--input', required=True, type=Path, help='local Suricata EVE JSONL file')
    parser.add_argument('--sensor-id', default='suricata-01')
    parser.add_argument('--collector-id', default='suricata-collector')
    parser.add_argument('--port', type=int, default=8000)
    parser.add_argument('--limit', type=int, default=1000)
    args = parser.parse_args()
    if (not 1 <= args.port <= 65535 or not 1 <= args.limit <= 1000
            or not IDENTIFIER.fullmatch(args.sensor_id)
            or not COLLECTOR_ID.fullmatch(args.collector_id)):
        parser.error('invalid port, limit, sensor ID, or collector ID')
    token = os.environ.get('AEGIS_COLLECTOR_TOKEN', '')
    if not token:
        print('AEGIS_COLLECTOR_TOKEN is required.', file=sys.stderr)
        return 2
    try:
        events = _load_alerts(args.input, args.sensor_id, args.limit)
        payload = {'events': events}
        digest = hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
        result = post(args.port, '/api/v1/ingest/deception', payload, token, {
            'X-Collector-ID': args.collector_id,
            'Idempotency-Key': 'suri-' + digest[:48],
        })
        if not result.get('analysis_id') or not isinstance(result.get('summary'), dict):
            raise ValueError('missing acknowledgement')
        summary = result['summary']
        print(f"Suricata alert batch acknowledged on loopback; processed={summary.get('processed', 0)}, duplicate={summary.get('duplicate', 0)}")
        return 0
    except urllib.error.HTTPError as exc:
        print(f'Local Suricata batch failed (HTTP {exc.code}).', file=sys.stderr)
    except (OSError, ValueError, urllib.error.URLError):
        print('Could not read an allowlisted Suricata alert batch or connect locally.', file=sys.stderr)
    return 1


if __name__ == '__main__':
    raise SystemExit(main())
