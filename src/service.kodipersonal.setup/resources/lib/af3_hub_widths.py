"""Extend AF3's generated label widths for custom text-tab positions.

AF3 3.5+ splits hubs into four left text tabs and right icon buttons. The
personal build moves later hubs left, so they need the same measured label
width and submenu centering constants as the stock text tabs.
"""
import copy
import json
import os


def extend_widths(config, tab_count):
    """Return a patched copy, or None if no change. Reject unknown schemas."""
    if not 4 <= tab_count <= 8:
        raise ValueError("invalid AF3 text tab count")
    result = copy.deepcopy(config)
    lookup, consts = result["lookup"], result["consts"]
    if not isinstance(lookup, dict) or not isinstance(consts, dict):
        raise ValueError("unrecognized AF3 generator schema")

    # The stock slot 3 must use positional hub lookups. Do not assume an
    # unknown future generator will interpret the same keys or rule syntax.
    label = lookup.get("hub_label_3")
    disabled = lookup.get("hub_disabled_3")
    width = consts.get("home_menu_item_w_3")
    submenu = consts.get("home_submenu_left_3")
    if (label != "$LOOKUP[label?menu=hubs&index=3]"
            or disabled != "$LOOKUP[disabled?menu=hubs&index=3]"
            or not isinstance(width, list)
            or "{hub_label_3}" not in json.dumps(width)
            or "{hub_disabled_3}" not in json.dumps(width)
            or not isinstance(submenu, str)
            or "{home_menu_item_w_3}" not in submenu):
        raise ValueError("AF3 stock width template changed")

    def copy_position(value, index):
        raw = json.dumps(value)
        for old, new in (
                ("&index=3]", f"&index={index}]"),
                ("hub_label_3", f"hub_label_{index}"),
                ("hub_disabled_3", f"hub_disabled_{index}"),
                ("home_menu_item_w_3", f"home_menu_item_w_{index}")):
            raw = raw.replace(old, new)
        return json.loads(raw)

    for index in range(4, tab_count):
        # Preserve newer upstream definitions if AF3 adds native support.
        for target, key, template in (
                (lookup, f"hub_label_{index}", label),
                (lookup, f"hub_disabled_{index}", disabled),
                (consts, f"home_menu_item_w_{index}", width),
                (consts, f"home_submenu_left_{index}", submenu)):
            if key not in target:
                target[key] = copy_position(template, index)
    return result if result != config else None


def apply(path, tab_count):
    """Patch only the generator config, with an atomic replacement."""
    with open(path, encoding="utf-8") as handle:
        config = json.load(handle)
    updated = extend_widths(config, tab_count)
    if updated is None:
        return False
    temporary = path + ".kodipersonal.tmp"
    try:
        with open(temporary, "w", encoding="utf-8") as handle:
            json.dump(updated, handle, indent=4, ensure_ascii=False)
            handle.write("\n")
        # Validate before replacing the skin's file.
        with open(temporary, encoding="utf-8") as handle:
            assert json.load(handle) == updated
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.remove(temporary)
    return True
