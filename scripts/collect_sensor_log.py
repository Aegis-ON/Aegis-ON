"""Forward Conpot JSON sessions or Suricata EVE alerts from a file or stdin."""
import argparse
from contextlib import nullcontext
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import sys
import time
from urllib.error import HTTPError, URLError

from collect_suricata_eve import COLLECTOR_ID, IDENTIFIER, MAX_LINE_BYTES, eve_alert
from collect_synthetic import post


TCP_SERVICES = {'guardian_ast', 'modbus', 'http', 'https', 's7comm', 'iec104',
                'ftp', 'enip', 'kamstrup_meter', 'kamstrup_management'}
UDP_SERVICES = {'snmp', 'tftp', 'ipmi', 'bacnet'}


def conpot_event(record, sensor_id):
    # T-Pot's pinned Conpot logger repeats the session start time and UUID on
    # every row. Emit one observation per session, regardless of request count.
    session = record['id']
    if not isinstance(session, str) or not session:
        raise ValueError('missing session ID')
    timestamp = datetime.fromisoformat(record['timestamp'])
    if timestamp.tzinfo is None:
        timestamp = timestamp.replace(tzinfo=timezone.utc)  # Conpot uses utcnow()
    stamp = timestamp.astimezone(timezone.utc).isoformat()
    service = record['data_type'].lower()
    transport = 'unknown'
    if service in TCP_SERVICES:
        transport = 'tcp'
    elif service in UDP_SERVICES:
        transport = 'udp'
    event_id = hashlib.sha256(session.encode()).hexdigest()[:32]
    return {
        'source_type': 'conpot', 'event_type': 'interaction', 'sensor_id': sensor_id,
        'timestamp': stamp, 'event_id': 'conpot-' + event_id, 'service': service,
        'source_ip': record['src_ip'], 'source_port': record['src_port'],
        'destination_ip': record['dst_ip'], 'destination_port': record['dst_port'],
        'protocol': transport,
    }


def send_event(event, args, token):
    payload = {'events': [event]}
    digest = hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()
    for attempt in range(4):
        try:
            response = post(args.port, '/api/v1/ingest/deception', payload, token,
                            {'X-Collector-ID': args.collector_id, 'Idempotency-Key': digest})
            if not response.get('analysis_id') or not isinstance(response.get('summary'), dict):
                raise ValueError('missing acknowledgement')
            return response
        except HTTPError as exc:
            if exc.code < 500 or attempt == 3:
                raise
        except (URLError, TimeoutError):
            if attempt == 3:
                raise
        time.sleep(2 ** attempt)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', choices=['conpot', 'suricata'], required=True)
    parser.add_argument('--input', default='-', help='JSON lines file, or - for stdin')
    parser.add_argument('--sensor-id', required=True)
    parser.add_argument('--collector-id', required=True)
    parser.add_argument('--port', type=int, default=8000)
    args = parser.parse_args()
    token = os.environ.get('AEGIS_COLLECTOR_TOKEN')
    if not token or not IDENTIFIER.fullmatch(args.sensor_id) or not COLLECTOR_ID.fullmatch(args.collector_id) or not 1 <= args.port <= 65535:
        parser.error('check token, port, collector ID and sensor ID')
    line_number = 0
    convert = conpot_event if args.source == 'conpot' else eve_alert
    try:
        stream = nullcontext(sys.stdin.buffer) if args.input == '-' else Path(args.input).open('rb')
        with stream as source:
            while raw := source.readline(MAX_LINE_BYTES + 1):
                line_number += 1
                if len(raw) > MAX_LINE_BYTES:
                    raise ValueError('line too large')
                if not raw.strip():
                    continue
                record = json.loads(raw)
                if not isinstance(record, dict):
                    raise ValueError('expected an object')
                event = convert(record, args.sensor_id)
                if event is not None:
                    ack = send_event(event, args, token)
                    print(f"line={line_number} received={ack['analysis_id']} replayed={ack.get('replayed', False)}", flush=True)
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError) as exc:
        reason = f'HTTP {exc.code}' if isinstance(exc, HTTPError) else type(exc).__name__
        print(f'Collection stopped at line {line_number} ({reason}). Replay the retained file after correction.', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
