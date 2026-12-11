"""Q-12 effort records: the format keeps measured and estimated values apart and never invents a
value (docs/collaboration/effort.md, doc 13 §3c). Level S."""

from __future__ import annotations

import re
import unittest
from pathlib import Path

DOC = Path(__file__).resolve().parents[1] / "docs" / "collaboration" / "effort.md"

SESSION_COLUMNS = ["Date", "Agent", "Activity", "Agent session (measured from the work log)",
                   "Human active time", "Rework", "Blockers / incidents"]
TIMING_COLUMNS = ["Date", "What", "Duration", "Source"]
DATE = re.compile(r"^(\d{4}-\d{2}-\d{2}|—)$")
# A human-time cell is a measured value, an explicitly labelled estimate, or "not recorded".
HUMAN = re.compile(r"^(not recorded|measured: .+|estimate: .+)$")
DURATION = re.compile(r"^(\d+(\.\d+)? (s|min|h)|none.*)$")


def tables(text: str) -> list[tuple[list[str], list[list[str]]]]:
    out, rows = [], []
    for line in text.splitlines() + [""]:
        if line.startswith("|"):
            rows.append([c.strip() for c in line.strip().strip("|").split("|")])
        elif rows:
            out.append((rows[0], [r for r in rows[2:]]))
            rows = []
    return out


class EffortFormatTest(unittest.TestCase):
    def setUp(self):
        self.text = DOC.read_text()
        self.tables = {tuple(h): body for h, body in tables(self.text)}

    def test_both_tables_exist_with_their_columns(self):
        self.assertIn(tuple(SESSION_COLUMNS), self.tables)
        self.assertIn(tuple(TIMING_COLUMNS), self.tables)

    def test_session_rows(self):
        rows = self.tables[tuple(SESSION_COLUMNS)]
        self.assertTrue(rows)
        for r in rows:
            with self.subTest(row=r[:3]):
                self.assertEqual(len(r), len(SESSION_COLUMNS))
                self.assertRegex(r[0], DATE)
                self.assertRegex(r[4], HUMAN)
                self.assertTrue(all(r))

    def test_timings_are_measured_with_a_source(self):
        rows = self.tables[tuple(TIMING_COLUMNS)]
        self.assertTrue(rows)
        for r in rows:
            with self.subTest(row=r[1]):
                self.assertEqual(len(r), len(TIMING_COLUMNS))
                self.assertRegex(r[0], DATE)
                self.assertRegex(r[2], DURATION)
                self.assertTrue(r[3])
                self.assertNotIn("estimate", r[2].lower(), "estimates do not belong in the measured table")

    def test_the_rule_against_reconstruction_is_stated(self):
        self.assertIn("Nothing is reconstructed", self.text)
        self.assertIn("**measured**", self.text)
        self.assertIn("**estimate**", self.text)


if __name__ == "__main__":
    unittest.main()
