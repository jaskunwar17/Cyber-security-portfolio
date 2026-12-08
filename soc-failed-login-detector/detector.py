#!/usr/bin/env python3
"""Detect repeated failed logins in normalized CSV training data."""
import argparse
import csv
import ipaddress
import json
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from pathlib import Path


def read_events(path):
    events = []
    with Path(path).open(newline='', encoding='utf-8') as handle:
        reader = csv.DictReader(handle)
        required = {'timestamp', 'event_id', 'username', 'source_ip'}
        if not required.issubset(reader.fieldnames or []):
            raise ValueError('CSV must contain timestamp, event_id, username, source_ip')
        for line, row in enumerate(reader, 2):
            try:
                stamp = datetime.fromisoformat(row['timestamp'].replace('Z', '+00:00'))
                if stamp.tzinfo is None:
                    raise ValueError('timestamp requires a timezone')
                username = row['username'].strip()
                if not username:
                    raise ValueError('username is empty')
                events.append({
                    'timestamp': stamp.astimezone(timezone.utc),
                    'event_id': int(row['event_id']),
                    'username': username,
                    'source_ip': str(ipaddress.ip_address(row['source_ip'].strip())),
                })
            except (ValueError, KeyError, AttributeError) as exc:
                raise ValueError(f'Invalid CSV row {line}: {exc}') from exc
    return events


def detect(events, threshold=5, window_seconds=300):
    if threshold < 2 or window_seconds <= 0:
        raise ValueError('threshold must be at least 2 and window must be positive')
    windows = defaultdict(deque)
    alerts = []
    for event in sorted(events, key=lambda item: item['timestamp']):
        if event['event_id'] != 4625:
            continue
        key = (event['source_ip'], event['username'])
        recent = windows[key]
        cutoff = event['timestamp'] - timedelta(seconds=window_seconds)
        while recent and recent[0] < cutoff:
            recent.popleft()
        recent.append(event['timestamp'])
        # Emit once on crossing the threshold. A later burst can alert again
        # after the count has fallen below the threshold.
        if len(recent) == threshold:
            alerts.append({
                'rule': 'repeated_failed_logins',
                'severity': 'medium',
                'source_ip': key[0],
                'username': key[1],
                'failure_count': len(recent),
                'window_seconds': window_seconds,
                'first_seen': recent[0].isoformat(),
                'last_seen': event['timestamp'].isoformat(),
                'assessment': 'Possible password guessing; analyst review required',
            })
    return alerts


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('input', type=Path)
    parser.add_argument('--threshold', type=int, default=5)
    parser.add_argument('--window-seconds', type=int, default=300)
    parser.add_argument('--output', type=Path, default=Path('alerts.json'))
    args = parser.parse_args()
    try:
        events = read_events(args.input)
        alerts = detect(events, args.threshold, args.window_seconds)
    except (ValueError, OSError) as exc:
        parser.exit(2, f'Error: {exc}\n')
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(alerts, indent=2) + '\n', encoding='utf-8')
    print(f'Read {len(events)} events; generated {len(alerts)} alert(s).')
    print(f'Alert report: {args.output}')


if __name__ == '__main__':
    main()
