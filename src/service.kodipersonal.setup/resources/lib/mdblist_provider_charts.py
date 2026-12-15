"""Forward provider/country to MDBList's documented chart API.

TMDb Helper's MDBList provider 1.1.5 only forwards rank. Guard each
anchor, include the new dimensions in the cache key, and leave other
versions alone when their layout differs.
"""
import os
import shutil

MARKER = "# kodipersonal-provider-charts-v1"
EDITS = (
    ("    rank = 1\n",
     "    rank = 1\n    provider = None\n    country = None\n"),
    ("(self.class_name, self.tmdb_type, self.rank, self.page, self.pmax)",
     "(self.class_name, self.tmdb_type, self.rank, self.provider, "
     "self.country, self.page, self.pmax)"),
    ("        return {'rank': self.rank}\n",
     "        return {k: v for k, v in (('rank', self.rank), "
     "('provider', self.provider), ('country', self.country)) if v}\n"),
    ("def get_items(self, *args, rank=1, **kwargs):\n        rank = try_int(rank)",
     "def get_items(self, *args, rank=1, provider=None, country=None, **kwargs):"
     "\n        self.list_properties.provider = provider"
     "\n        self.list_properties.country = country\n        rank = try_int(rank)"),
)


def patch_source(source):
    if MARKER in source:
        return None
    if "class ListMDbListStreamingChartProperties(" not in source:
        raise ValueError("streaming chart class is missing")
    for original, _ in EDITS:
        if source.count(original) != 1:
            raise ValueError("streaming chart implementation changed")
    for original, new in EDITS:
        source = source.replace(original, new, 1)
    result = source + "\n" + MARKER + "\n"
    compile(result, "lists_charts.py", "exec")
    return result


def apply(addon_path):
    # Resolve the module by its own package, not any unrelated lists_charts.py.
    candidates = []
    for root, _, files in os.walk(os.path.join(addon_path, "resources")):
        if ("lists_charts.py" in files and os.path.basename(root) == "directories"
                and os.path.basename(os.path.dirname(root)) == "tmdbhelper_sync_mdblist"):
            candidates.append(os.path.join(root, "lists_charts.py"))
    if len(candidates) != 1:
        raise ValueError("could not identify one MDBList streaming chart module")
    path = candidates[0]
    with open(path, encoding="utf-8") as handle:
        updated = patch_source(handle.read())
    if updated is None:
        return False
    shutil.copy2(path, path + ".kodipersonal.bak")
    temporary = path + ".kodipersonal.tmp"
    with open(temporary, "w", encoding="utf-8") as handle:
        handle.write(updated)
    os.replace(temporary, path)
    cache = os.path.join(os.path.dirname(path), "__pycache__")
    if os.path.isdir(cache):
        for name in os.listdir(cache):
            if name.startswith("lists_charts.") and name.endswith(".pyc"):
                os.remove(os.path.join(cache, name))
    return True
