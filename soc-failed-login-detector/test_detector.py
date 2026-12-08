import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from detector import detect, read_events


def event(seconds, user='casey', ip='198.51.100.25', event_id=4625):
    return {'timestamp': datetime(2026, 1, 15, tzinfo=timezone.utc) + timedelta(seconds=seconds),
            'username': user, 'source_ip': ip, 'event_id': event_id}


class DetectorTests(unittest.TestCase):
    def test_burst_alerts_once(self):
        result = detect([event(i * 20) for i in range(6)])
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]['failure_count'], 5)

    def test_inclusive_five_minute_boundary(self):
        self.assertEqual(len(detect([event(s) for s in [0, 100, 200, 250, 300]])), 1)
        self.assertEqual(detect([event(s) for s in [0, 100, 200, 250, 301]]), [])

    def test_unordered_input(self):
        self.assertEqual(len(detect([event(i * 20) for i in reversed(range(5))])), 1)

    def test_separate_users_and_sources(self):
        records = [event(i, user=f'user{i}') for i in range(5)]
        records += [event(i, ip=f'192.0.2.{i+1}') for i in range(5)]
        self.assertEqual(detect(records), [])

    def test_successes_do_not_count(self):
        self.assertEqual(detect([event(i, event_id=4624) for i in range(6)]), [])

    def test_new_burst_after_window_expires(self):
        records = [event(i * 10) for i in range(5)]
        records += [event(1000 + i * 10) for i in range(5)]
        self.assertEqual(len(detect(records)), 2)

    def test_invalid_timestamp_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'bad.csv'
            path.write_text('timestamp,event_id,username,source_ip\n2026-01-01T00:00:00,4625,x,192.0.2.1\n')
            with self.assertRaisesRegex(ValueError, 'timezone'):
                read_events(path)

    def test_example_has_one_alert(self):
        self.assertEqual(len(detect(read_events(Path(__file__).with_name('sample_logins.csv')))), 1)


if __name__ == '__main__':
    unittest.main()
