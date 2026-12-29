import unittest


class CertwatchCsvTests(unittest.TestCase):
    def test_csv(self):
        import contextlib, io
        import certwatch
        with contextlib.redirect_stdout(io.StringIO()) as out:
            certwatch.main(["gopher://example.com", "--csv"])
        lines = out.getvalue().splitlines()
        self.assertEqual(lines[0], "host,status,days_left,detail")
        self.assertIn("error", lines[1])
