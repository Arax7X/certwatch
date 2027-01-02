import unittest

import certwatch


class MetricsTest(unittest.TestCase):
    def test_hosts_that_did_not_answer_have_no_days(self):
        text = certwatch.metrics([{"target": 'a"b', "status": "ok", "days_left": 40},
                                  {"target": "down", "status": "error", "days_left": None}])
        self.assertIn('certwatch_ok{host="a\\"b"} 1', text)
        self.assertIn('certwatch_ok{host="down"} 0', text)
        self.assertIn('certwatch_days_left{host="a\\"b"} 40', text)
        self.assertNotIn('certwatch_days_left{host="down"}', text)

if __name__ == "__main__":
    unittest.main()
