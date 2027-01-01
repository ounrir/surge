import fnmatch
import re
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import convert


class WildcardTests(unittest.TestCase):
    def test_suffix_and_single_keyword(self):
        rules = [
            "DOMAIN-WILDCARD,hw-*.biliapi.net",
            "DOMAIN-WILDCARD,ali-*.biliapi.net",
            "DOMAIN-WILDCARD,*ad*partial.example.org",
            "DOMAIN-WILDCARD,*.ad*partial.org",
        ]
        expected = [
            "AND,((DOMAIN-SUFFIX,example.org),(DOMAIN-WILDCARD,*ad*partial.example.org))",
            "AND,((DOMAIN-SUFFIX,biliapi.net),(OR,((DOMAIN-WILDCARD,ali-*.biliapi.net),"
            "(DOMAIN-WILDCARD,hw-*.biliapi.net))))",
            "AND,((DOMAIN-KEYWORD,partial.org),(DOMAIN-WILDCARD,*.ad*partial.org))",
        ]
        self.assertEqual(convert.optimize_block(rules), expected)
        self.assertEqual(convert.optimize_block(reversed(rules)), expected)

    def test_keyword_reduction(self):
        rules = ["DOMAIN-WILDCARD," + p for p in ("*ad*", "*tracker.*", "*adtracker*", "*ads*")]
        self.assertEqual(convert.optimize_block(rules), [
            "AND,((DOMAIN-KEYWORD,tracker),(OR,((DOMAIN-WILDCARD,*adtracker*),"
            "(DOMAIN-WILDCARD,*tracker.*))))",
            "AND,((DOMAIN-KEYWORD,ad),(OR,((DOMAIN-WILDCARD,*ad*),(DOMAIN-WILDCARD,*ads*))))",
        ])

    def test_necessary_guards_and_coverage(self):
        patterns = ["*", "*.*", "*a*.co.uk", "a*b*.x.y.z", "*abc.*", "*.foo*bar.com",
                    "x*.foo..com", "*example.com", "*x.y.", "*X_y-*", "*.test.*.com"]
        rows = convert.optimize_block({"DOMAIN-WILDCARD," + p for p in patterns})
        seen = []
        for row in rows:
            if row.startswith("DOMAIN-WILDCARD,"):
                seen.append(row.split(",")[1])
                continue
            kind, value = re.match(r"AND,\(\(DOMAIN-(SUFFIX|KEYWORD),([^()]+)\)", row).groups()
            if kind == "SUFFIX":
                self.assertRegex(value, r"^[^.]+(?:\.[^.]+)+$")
            for pattern in re.findall(r"\(DOMAIN-WILDCARD,([^()]+)\)", row):
                seen.append(pattern)
                for fill in ("", "a", "x.y"):
                    host = pattern.replace("*", fill)
                    self.assertTrue(fnmatch.fnmatchcase(host, pattern))
                    if kind == "SUFFIX":
                        self.assertTrue(host.endswith("." + value))
                    else:
                        self.assertIn(value, host)
        self.assertCountEqual(seen, patterns)
        self.assertIn("DOMAIN-WILDCARD,*", rows)
        self.assertIn("DOMAIN-WILDCARD,*.*", rows)

    def test_only_normal_block_is_optimized(self):
        lines = ["||safe.org^", "|ad*.x.org^", "|ad*.x.org^", "@@|ok*.x.org^",
                 "|bad*.x.org^$important", "*gone*", "*gone*$badfilter"]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with patch.object(convert, "__file__", str(root / "convert.py")):
                convert.convert(lines)
            self.assertEqual({p.name: p.read_text() for p in root.iterdir()}, {
                "allow.list": "DOMAIN-WILDCARD,ok*.x.org\n",
                "block-important.list": "DOMAIN-WILDCARD,bad*.x.org\n",
                "block.list": "DOMAIN-SUFFIX,safe.org\n"
                              "AND,((DOMAIN-SUFFIX,x.org),(DOMAIN-WILDCARD,ad*.x.org))\n",
            })


if __name__ == "__main__":
    unittest.main()
