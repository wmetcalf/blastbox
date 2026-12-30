import unittest
from pull_status import project


class PullStatusTests(unittest.TestCase):
    def setUp(self):
        self.sample = dict(schema=1, at=20, connection="connected", last_heartbeat=19,
                           certificate_expires="2028-05-19T00:00:00Z", update_required=False,
                           claim=True, polls={"williamtells": True},
                           engines=[dict(name="williamtells", sandbox="seatbelt", slots=1,
                                         busy=0, selftest_ok=True)],
                           events=[dict(engine="williamtells", id="job123", outcome="done", at=19)])

    def test_read_only(self):
        row = project(self.sample, 21)["engines"][0]
        self.assertIn("job123", row["reason"])
        self.assertEqual((row["state"], row["capabilities"]), ("idle", []))
        self.sample["polls"]["williamtells"] = False
        self.assertEqual(project(self.sample, 21)["engines"][0]["connection"], "reconnecting")

    def test_stale(self):
        row = project(self.sample, 36)["engines"][0]
        self.assertEqual((row["connection"], row["state"]), ("stale", "unavailable"))

    def test_liveness(self):
        self.assertFalse(project(self.sample, 35)['pull_fresh'])
        self.sample['connection'] = 'stopped'
        self.assertFalse(project(self.sample, 21)['pull_fresh'])
        self.sample.update(connection='connected', draining=True)
        self.assertEqual(project(self.sample, 21)['engines'][0]['state'], 'draining')

    def test_old_lock(self):
        from tempfile import TemporaryDirectory
        from pathlib import Path
        from pull_status import profiles
        with TemporaryDirectory() as home:
            root = Path(home) / '.local/state/blastbox-agent'
            root.mkdir(parents=True)
            (root / 'agent.lock').touch()
            self.assertEqual(profiles(Path(home)), [])


class MixedTrayTests(unittest.TestCase):
    def test_partial_failure_keeps_fault_visible(self):
        from pull_status import mixed_service_summary
        pull = '/agent/operator-status.json'
        ready = dict(name='William Tells', state='idle', connection='connected')
        fault = dict(name='Second service', state='unavailable')
        snapshots = {pull: {'engines': [ready]}, 'other': {'engines': [fault]}}
        freshness = {pull: 'fresh', 'other': 'fresh'}
        self.assertEqual(mixed_service_summary(snapshots, freshness),
                         'William Tells online · Second service unavailable')
        for state in ('draining', 'connecting', 'unavailable', 'paused'):
            ready['state'] = state
            self.assertIsNone(mixed_service_summary(snapshots, freshness))
        ready['state'] = 'running'
        self.assertIsNotNone(mixed_service_summary(snapshots, freshness))
        for endpoint in freshness:
            self.assertIsNone(mixed_service_summary(snapshots, {**freshness, endpoint: 'stale'}))


class HostSummaryTests(unittest.TestCase):
    def test_local_status_is_not_a_heartbeat(self):
        from pull_status import host_summary
        p = '/agent/operator-status.json'
        data = {p: {'engines': [dict(state='idle', connection='connected')]},
                'other': {'engines': [dict(state='unavailable', connection='disconnected')]}}
        fresh = dict.fromkeys(data, 'fresh')
        self.assertEqual(host_summary(data, fresh), 'Host online · 1/2 engines active')
        for quality in ('stale', 'connecting', 'disconnected'):
            self.assertNotIn('online', host_summary(data, {**fresh, p: quality}))
            self.assertIn('unconfirmed', host_summary(data, {**fresh, 'other': quality}))
        data[p]['engines'][0]['connection'] = 'reconnecting'
        self.assertNotIn('online', host_summary(data, fresh))
        self.assertIsNone(host_summary(data, {'other': 'fresh'}))
