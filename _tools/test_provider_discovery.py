"""Run from the repo root: python3 -m unittest discover -s _tools."""
import importlib.util
import json
from functools import cached_property
from pathlib import Path
import unittest
from urllib.parse import parse_qs, urlsplit


ROOT = Path(__file__).resolve().parents[1]
RES = ROOT / "src/service.kodipersonal.setup/resources"
spec = importlib.util.spec_from_file_location(
    "provider_patch", RES / "lib/mdblist_provider_charts.py")
patch = importlib.util.module_from_spec(spec)
spec.loader.exec_module(patch)

# Relevant class surface from the installed MDBList provider 1.1.5.
UPSTREAM = """class ListMDbListStreamingChartProperties(object):
    rank = 1

    @cached_property
    def cache_name_tuple(self):
        return (self.class_name, self.tmdb_type, self.rank, self.page, self.pmax)

    @cached_property
    def response_kwgs(self):
        return {'rank': self.rank}

class ListMDbListStreamingChart(Base):
    def get_items(self, *args, rank=1, **kwargs):
        rank = try_int(rank)
        self.list_properties.rank = rank if rank in (1, 7, 30) else 1
        return super().get_items(*args, **kwargs)
"""


class ProviderDiscoveryTest(unittest.TestCase):
    def test_provider_routes(self):
        cfg = json.loads((RES / "config/lists.json").read_text())
        sections = [s for s in cfg["sections"] if "provider_id" in s]
        self.assertEqual([s["name"] for s in sections],
                         ["Netflix", "Max", "Apple TV+", "Disney+", "Prime Video"])
        for s in sections:
            with self.subTest(provider=s["name"]):
                file = RES / "menu" / f'skinvariables-shortcut-{s["slot"]}widgets.json'
                rows = json.loads(file.read_text())
                self.assertEqual([r["label"] for r in rows], ["New Movies", "Latest Series",
                                 "Trending Series", "Trending Movies", "Top Rated"])
                q = [parse_qs(urlsplit(r["path"]).query) for r in rows]
                self.assertEqual(q[0]["list_id"], [str(s["mdblist_movie_id"])])
                self.assertEqual(q[1]["list_id"], [str(s["mdblist_tv_id"])])
                for i, sort in ((0, "releasedigital"), (1, "last_air_date")):
                    self.assertEqual(q[i]["info"], ["mdblist_userlist"])
                    self.assertEqual(q[i]["sort_by"], [sort])
                    self.assertEqual(q[i]["sort_how"], ["asc"])
                for i, media in ((2, "tv"), (3, "movie")):
                    self.assertEqual(q[i]["info"], ["mdblist_streamingchart"])
                    self.assertEqual(q[i]["tmdb_type"], [media])
                    self.assertEqual(q[i]["provider"], [s["chart_provider"]])
                    self.assertEqual(q[i]["country"], ["US"])
                    self.assertEqual(q[i]["rank"], ["7"])
                self.assertEqual(q[4]["info"], ["discover"])

    def test_chart_patch_passes_dimensions_and_is_idempotent(self):
        class Base:
            def get_items(self, *args, **kwargs):
                return self.list_properties.response_kwgs
        source = patch.patch_source(UPSTREAM)
        self.assertIsNone(patch.patch_source(source))
        ns = {"Base": Base, "try_int": int, "cached_property": cached_property}
        exec(source, ns)
        Chart = ns["ListMDbListStreamingChart"]
        Props = ns["ListMDbListStreamingChartProperties"]
        cache_keys = []
        for provider in (None, "nfx", "mxx"):
            c = Chart()
            c.list_properties = Props()
            p = c.list_properties
            p.class_name, p.tmdb_type, p.page, p.pmax = "test", "tv", 1, 1
            expected = {"rank": 7, "provider": provider, "country": "US"} if provider else {"rank": 1}
            actual = c.get_items(rank=7, provider=provider, country="US") if provider else c.get_items()
            self.assertEqual(actual, expected)
            cache_keys.append(p.cache_name_tuple)
        self.assertEqual(len(set(cache_keys)), 3)

    def test_patch_stands_down_on_unrecognized_source(self):
        with self.assertRaises(ValueError):
            patch.patch_source(UPSTREAM.replace("rank = 1", "rank = 7"))


if __name__ == "__main__":
    unittest.main()
