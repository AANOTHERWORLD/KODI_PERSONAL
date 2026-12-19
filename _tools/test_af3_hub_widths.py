"""Regression checks for AF3's expanded horizontal hub navigation."""
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("af3_hub_widths", ROOT /
    "src/service.kodipersonal.setup/resources/lib/af3_hub_widths.py")
PATCH = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(PATCH)


def stock():
    config = {"lookup": {}, "consts": {}, "other": {"keep": True}}
    for i in range(4):
        config["lookup"][f"hub_label_{i}"] = f"$LOOKUP[label?menu=hubs&index={i}]"
        config["lookup"][f"hub_disabled_{i}"] = f"$LOOKUP[disabled?menu=hubs&index={i}]"
        config["consts"][f"home_menu_item_w_{i}"] = [
            {"rules": [f"{{hub_disabled_{i}}}==True"], "value": "0"},
            {"rules": ["!Skin.HasSetting(HomeSwitcher.EnableIcons)"],
             "value": {"content": f"{{hub_label_{i}}}", "font": "font_main_bold", "pad": "30"}},
            "100"]
        config["consts"][f"home_submenu_left_{i}"] = f"$MATH[{{home_menu_item_w_{i}}} / 2 - 140]"
    return config


class TestAF3HubWidths(unittest.TestCase):
    def test_six_text_hubs(self):
        before = stock()
        after = PATCH.extend_widths(before, 6)
        for i in (4, 5):
            self.assertEqual(after["lookup"][f"hub_label_{i}"], f"$LOOKUP[label?menu=hubs&index={i}]")
            self.assertIn(f"{{hub_label_{i}}}", json.dumps(after["consts"][f"home_menu_item_w_{i}"]))
            self.assertIn(f"{{hub_disabled_{i}}}", json.dumps(after["consts"][f"home_menu_item_w_{i}"]))
            self.assertIn(f"{{home_menu_item_w_{i}}}", after["consts"][f"home_submenu_left_{i}"])
        self.assertNotIn("home_menu_item_w_4", before["consts"])
        self.assertEqual(after["other"], before["other"])
        self.assertIsNone(PATCH.extend_widths(after, 6))

    def test_keep_native_definitions(self):
        c = stock()
        c["consts"]["home_menu_item_w_4"] = "180"
        after = PATCH.extend_widths(c, 6)
        self.assertEqual(after["consts"]["home_menu_item_w_4"], "180")
        self.assertIsNotNone(after["consts"].get("home_menu_item_w_5"))

    def test_reject_unknown_schema_without_writing(self):
        c = stock()
        del c["lookup"]["hub_label_3"]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "generator.json"
            path.write_text(json.dumps(c))
            original = path.read_bytes()
            with self.assertRaises(ValueError):
                PATCH.apply(str(path), 6)
            self.assertEqual(path.read_bytes(), original)

    def test_real_file_replacement_is_idempotent(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "generator.json"
            path.write_text(json.dumps(stock()))
            self.assertTrue(PATCH.apply(str(path), 6))
            self.assertFalse(PATCH.apply(str(path), 6))
            self.assertFalse(Path(str(path) + ".kodipersonal.tmp").exists())


if __name__ == "__main__":
    unittest.main()
