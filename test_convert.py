import fnmatch
import re
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import convert


class WildcardTests(unittest.TestCase):
    def test_anchors(self):
        rules = convert.host_rules("||ad*.example.org^")
        patterns = [rule.removeprefix("DOMAIN-WILDCARD,") for rule in rules]
        for host, expected in [
            ("ad.example.org", True), ("x.y.ads.example.org", True),
            ("bad.example.org", False), ("ads.example.org.net", False),
        ]:
            self.assertEqual(any(fnmatch.fnmatchcase(host, p) for p in patterns), expected, host)

    def test_coverage_and_guards(self):
        patterns = ["*", "*.*", "hw-*.biliapi.net", "ali-*.biliapi.net",
                    "*ad*", "*ads*", "*tracker.*", "*adtracker*", "*.ad*partial.org",
                    "*a*.co.uk", "a*b*.x.y.z", "x*.foo..com", "*example.com",
                    "*x.y.", "*X_y-*", "*.test.*.com"]
        wildcard = r"DOMAIN-WILDCARD,[\w.*-]+"
        item = rf"\({wildcard}\)"
        condition = rf"{item}|\(OR,\({item}(?:,{item})+\)\)"
        guarded = rf"AND,\(\(DOMAIN-(SUFFIX|KEYWORD),([\w.-]+)\),({condition})\)"
        seen = []
        rows = convert.optimize_block(["DOMAIN-WILDCARD," + p for p in patterns])
        self.assertTrue(any(row.startswith("AND,") for row in rows))
        for row in rows:
            if re.fullmatch(wildcard, row):
                seen.append(row.split(",")[1])
                continue
            match = re.fullmatch(guarded, row)
            self.assertIsNotNone(match, row)
            kind, value, body = match.groups()
            if kind == "SUFFIX":
                self.assertRegex(value, r"^[\w-]+(?:\.[\w-]+)+$")
            for pattern in re.findall(r"DOMAIN-WILDCARD,([^()]+)", body):
                seen.append(pattern)
                # 前置条件必须对所有通配符展开成立，包括空串和跨标签匹配。
                if kind == "SUFFIX":
                    self.assertTrue(pattern.endswith("." + value), row)
                else:
                    self.assertIn(value, pattern)
        self.assertCountEqual(seen, patterns)

    def test_rule_priority(self):
        lines = ["||safe.org^", "|ad*.x.org^", "|ad*.x.org^", "@@|ad*.x.org^",
                 "|ads*.x.org^$important", "*gone*$badfilter", "*gone*"]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with patch.object(convert, "__file__", str(root / "convert.py")):
                convert.convert(lines)
            rules = {p.stem: p.read_text().splitlines() for p in root.glob("*.list")}

        self.assertEqual(rules["allow"], ["DOMAIN-WILDCARD,ad*.x.org"])
        self.assertEqual(rules["block-important"], ["DOMAIN-WILDCARD,ads*.x.org"])
        block = rules["block"]
        block.remove("DOMAIN-SUFFIX,safe.org")
        self.assertEqual(len(block), 1)
        self.assertEqual(re.findall(r"DOMAIN-WILDCARD,([^()]+)", block[0]), ["ad*.x.org"])


if __name__ == "__main__":
    unittest.main()
