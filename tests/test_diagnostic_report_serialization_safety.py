"""P1-1: Differential correctness & anti-aliasing tests for extractor/diagnostic_report.py::_fast_asdict."""

import dataclasses
import json
import unittest
from collections import namedtuple
from dataclasses import dataclass, field
from typing import Any, Dict, List, Tuple

from extractor.diagnostic_report import _fast_asdict


@dataclass
class _Leaf:
    name: str
    score: float
    tags: List[str] = field(default_factory=list)


@dataclass
class _Outer:
    mapping: Dict[str, Any]
    items: List[Any]
    pair: Tuple[Any, ...]
    meta: Dict[str, Any] = field(default_factory=dict)


_NT = namedtuple("_NT", ["label", "payload"])


class TestFastAsdictSafety(unittest.TestCase):
    def test_01_nested_dataclass_inside_dict_matches_stdlib_asdict(self):
        """A dataclass nested inside a dict (and list/tuple inside a dict) must be converted
        identically to dataclasses.asdict() and be JSON-serializable."""
        obj = _Outer(
            mapping={
                "leaf": _Leaf("alpha", 0.95, ["a", "b"]),
                "nested_list": [{"inner": _Leaf("beta", 0.5, [])}],
                "named": _NT("n1", _Leaf("gamma", 0.1, ["z"])),
            },
            items=[_Leaf("delta", 1.0, ["x"]), {"k": _Leaf("eps", 0.2, [])}],
            pair=(_Leaf("zeta", 0.3, ["p"]), {"q": 42}),
            meta={"plain": {"a": 1, "b": [1, 2, "three", None, True]}},
        )
        ref = dataclasses.asdict(obj)
        got = _fast_asdict(obj)
        self.assertEqual(got, ref)
        self.assertEqual(json.dumps(got, sort_keys=True), json.dumps(ref, sort_keys=True))

    def test_02_no_mutable_aliasing_on_returned_dicts_and_lists(self):
        """Mutating nested dicts/lists returned by _fast_asdict() must NEVER mutate the source dataclass."""
        shared = {"count": 1, "nested": [10, 20]}
        obj = _Outer(
            mapping={"a": shared, "b": shared},
            items=[shared],
            pair=(shared,),
        )
        got = _fast_asdict(obj)
        got["mapping"]["a"]["count"] = 999
        got["mapping"]["a"]["nested"].append(30)
        got["items"][0]["count"] = 777

        # Source dataclass and sibling references must remain untouched
        self.assertEqual(obj.mapping["a"]["count"], 1)
        self.assertEqual(obj.mapping["a"]["nested"], [10, 20])
        self.assertEqual(got["mapping"]["b"]["count"], 1)
        self.assertEqual(got["mapping"]["b"]["nested"], [10, 20])


if __name__ == "__main__":
    unittest.main()
