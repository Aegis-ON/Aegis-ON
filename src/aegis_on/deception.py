"""Strict, privacy-conscious event contract for OT decoy and network alerts."""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import ipaddress
import json
import re


FIELDS = {
    'event_id', 'timestamp', 'sensor_id', 'source_type', 'event_type',
    'source_ip', 'source_port', 'destination_ip', 'destination_port',
    'protocol', 'service', 'signature_id', 'signature', 'severity',
}
REQUIRED = {
    'event_id', 'timestamp', 'sensor_id', 'source_type', 'event_type',
    'source_ip', 'destination_ip', 'destination_port', 'protocol',
}
_IDENTIFIER = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$')
_LABEL = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._/ -]{0,63}$')


def _digest(value) -> str:
    encoded = json.dumps(value, ensure_ascii=True, sort_keys=True,
                         separators=(',', ':'), allow_nan=False).encode('utf-8')
    return hashlib.sha256(encoded).hexdigest()


def _text(value, limit: int, pattern: re.Pattern | None = None) -> str:
    if (not isinstance(value, str) or not value or len(value) > limit
            or any(0xD800 <= ord(char) <= 0xDFFF or ord(char) < 32 for char in value)):
        raise ValueError('invalid deception text')
    if pattern is not None and not pattern.fullmatch(value):
        raise ValueError('invalid deception label')
    return value


def _port(value, *, required: bool = False):
    if value is None and not required:
        return None
    if type(value) is not int or not 1 <= value <= 65535:
        raise ValueError('invalid deception port')
    return value


def _address(value) -> str:
    if not isinstance(value, str) or len(value) > 64:
        raise ValueError('invalid deception address')
    address = ipaddress.ip_address(value)
    if address.is_unspecified or address.is_multicast:
        raise ValueError('invalid deception address')
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        address = address.ipv4_mapped
    return str(address)


def normalize_deception(payload, collector_id: str) -> tuple[list[dict], list[dict]]:
    """Validate the adapter contract and return events plus safe dedupe indexes.

    Conpot and Suricata logs vary by deployment. A sensor-side adapter must map
    them to this small schema; payloads, commands, credentials, and arbitrary
    vendor fields are deliberately rejected.
    """
    if not isinstance(payload, dict) or set(payload) != {'events'}:
        raise ValueError('invalid deception batch')
    records = payload['events']
    if not isinstance(records, list) or not 1 <= len(records) <= 1000:
        raise ValueError('invalid deception batch')

    events, entries, seen = [], [], set()
    for index, record in enumerate(records):
        if (not isinstance(record, dict) or not REQUIRED.issubset(record)
                or not set(record).issubset(FIELDS)):
            raise ValueError('invalid deception record')
        event_id = _text(record['event_id'], 128, _IDENTIFIER)
        sensor_id = _text(record['sensor_id'], 64, _IDENTIFIER)
        source_type = record['source_type']
        event_type = record['event_type']
        if source_type == 'conpot':
            if event_type != 'interaction' or any(
                record.get(key) is not None for key in ('signature', 'signature_id', 'severity')
            ):
                raise ValueError('invalid Conpot observation')
            event_kind = 'ot_interaction'
        elif source_type == 'suricata':
            if event_type != 'alert':
                raise ValueError('only Suricata alerts are accepted')
            event_kind = 'network_alert'
        else:
            raise ValueError('unsupported deception source')

        raw_timestamp = _text(record['timestamp'], 64)
        timestamp = datetime.fromisoformat(raw_timestamp.replace('Z', '+00:00'))
        if timestamp.tzinfo is None:
            raise ValueError('deception timestamp must have an offset')
        timestamp = timestamp.astimezone(timezone.utc).isoformat()
        source_ip = _address(record['source_ip'])
        destination_ip = _address(record['destination_ip'])
        source_port = _port(record.get('source_port'))
        destination_port = _port(record.get('destination_port'), required=True)
        protocol = _text(record['protocol'], 24, _LABEL).upper()
        service = record.get('service')
        if service is not None:
            service = _text(service, 64, _LABEL)

        signature = record.get('signature')
        signature_id = record.get('signature_id')
        severity = record.get('severity')
        if source_type == 'suricata':
            signature = _text(signature, 160)
            if signature_id is not None and (type(signature_id) is not int or not 0 <= signature_id <= 2**32 - 1):
                raise ValueError('invalid Suricata signature id')
            if type(severity) is not int or not 1 <= severity <= 4:
                raise ValueError('invalid Suricata severity')

        normalized = {
            'input_index': index,
            'external_event_id': event_id,
            'timestamp': timestamp,
            'sensor_id': sensor_id,
            'source_type': source_type,
            'event_type': event_type,
            'event_kind': event_kind,
            'source_ip': source_ip,
            'source_port': source_port,
            'destination_ip': destination_ip,
            'destination_port': destination_port,
            'protocol': protocol,
            'service': service,
            'signature_id': signature_id,
            'signature': signature,
            'severity': severity,
        }
        identity = _digest(['deception-v1', collector_id, source_type, sensor_id, event_id])
        if identity in seen:
            raise ValueError('duplicate deception event id')
        seen.add(identity)
        event_key = 'deception-' + identity[:32]
        host_key = _digest(['deception-sensor-v1', collector_id, sensor_id.casefold()])
        entries.append({
            'event_key': identity,
            'fingerprint': 'sha256-v1:' + _digest(normalized),
            'host_key': host_key,
            'occurred': timestamp,
            'destination_key': None,
            'outbound': False,
            'event_id': event_key,
            'host_display': '',
        })
        normalized['event_id'] = event_key
        events.append(normalized)
    return events, entries
