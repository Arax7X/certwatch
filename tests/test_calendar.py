import unittest

import certwatch


class CalendarTest(unittest.TestCase):
    def test_each_expiry_becomes_an_event(self):
        results = [{"target": "a.test:8443", "detail": "expires 2027-03-04 (issuer certificate R1)"},
                   {"target": "b,c", "detail": "expires 2027-05-06"},
                   {"target": "down.test", "detail": "timed out"}]
        text = certwatch.calendar(results, "20270101T000000Z")
        self.assertEqual(text.count("BEGIN:VEVENT"), 2)
        self.assertIn("DTSTART;VALUE=DATE:20270304\r\n", text)
        self.assertIn("UID:a.test-8443@certwatch.invalid\r\n", text)
        self.assertIn("SUMMARY:Certificate expires: b\\,c\r\n", text)
        self.assertTrue(text.endswith("END:VCALENDAR\r\n"))

if __name__ == "__main__":
    unittest.main()
