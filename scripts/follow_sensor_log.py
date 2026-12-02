"""Read complete JSONL records from the live T-Pot log and its retained rotations."""
import argparse
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import time

from collect_sensor_log import conpot_event, eve_alert, send_event, MAX_LINE_BYTES


def rotations(path):
    # T-Pot uses logrotate copytruncate + gzip. Also accept rename/create
    # rotations and logrotate's dateext names.
    pattern = re.compile(re.escape(path.name) + r'(?:\.\d+|[-.]\d{8}(?:[-_]\d+)?)(?:\.gz)?$')
    archived = []
    for entry in path.parent.iterdir():
        if pattern.fullmatch(entry.name) and not entry.is_symlink():
            try:
                archived.append((entry.stat().st_mtime_ns, entry))
            except FileNotFoundError:
                continue
    return [entry for _, entry in sorted(archived)] + [path]


def anchor(stream, offset):
    stream.seek(max(0, offset - 256))
    return hashlib.sha256(stream.read(min(offset, 256))).digest()


def consume(path, db, args, token):
    compressed = path.suffix == '.gz'
    convert = conpot_event if args.source == 'conpot' else eve_alert
    with path.open('rb') as raw:
        stat = os.fstat(raw.fileno())
        file_id = f'{stat.st_dev}:{stat.st_ino}'
        saved = db.execute('SELECT pos,anchor,size,mtime FROM cursors WHERE id=?', (file_id,)).fetchone()
        if saved and (stat.st_size, stat.st_mtime_ns) == saved[2:]:
            return
        stream = gzip.GzipFile(fileobj=raw) if compressed else raw
        pos = 0
        if saved and (compressed or stat.st_size >= saved[0]) and anchor(stream, saved[0]) == saved[1]:
            pos = saved[0]
        stream.seek(pos)
        tail = b''
        if pos:
            stream.seek(max(0, pos - 256))
            tail = stream.read(min(pos, 256))
        def save(complete=False):
            with db:
                db.execute('INSERT OR REPLACE INTO cursors VALUES (?,?,?,?,?)',
                           (file_id, pos, hashlib.sha256(tail).digest(),
                            stat.st_size if complete else -1, stat.st_mtime_ns if complete else -1))
        while True:
            line = stream.readline(MAX_LINE_BYTES + 1)
            if not line:
                save(True)
                return
            if len(line) > MAX_LINE_BYTES:
                raise ValueError(f'oversize record at {path.name} byte {pos}')
            if not line.endswith(b'\n'):
                return  # writer has not finished this record
            if line.strip():
                record = json.loads(line)
                if not isinstance(record, dict):
                    raise ValueError(f'invalid record at {path.name} byte {pos}')
                event = convert(record, args.sensor_id)
                if event is not None:
                    send_event(event, args, token)
            pos += len(line)
            tail = (tail + line[-256:])[-256:]
            save()  # an interrupted HTTP acknowledgement can safely be replayed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', choices=['conpot', 'suricata'], required=True)
    parser.add_argument('--input', type=Path, required=True)
    parser.add_argument('--state', type=Path, required=True)
    parser.add_argument('--port', type=int, default=8766)
    parser.add_argument('--sensor-id', required=True)
    parser.add_argument('--collector-id', required=True)
    parser.add_argument('--token-file', type=Path, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    token = args.token_file.read_text().strip()
    db = sqlite3.connect(args.state)
    db.execute('CREATE TABLE IF NOT EXISTS cursors (id TEXT PRIMARY KEY,pos INTEGER,anchor BLOB,size INTEGER,mtime INTEGER)')
    while True:
        if args.input.parent.is_dir():
            for path in rotations(args.input):
                try:
                    consume(path, db, args, token)
                except FileNotFoundError:
                    continue  # rotation between listing and opening
                except EOFError:
                    continue  # gzip trailer not written yet
        time.sleep(0.5)


if __name__ == '__main__':
    main()
