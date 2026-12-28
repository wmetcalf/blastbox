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
