"""Guarded TMDbHelper integration, matching native 6.22.0 and 6.22.9 anchors.

Preserves native listing items and routing. No third-party source shipped:
only our standalone hook and narrowly scoped source insertions on the device.
"""
import os
from pathlib import Path
import shutil
import tempfile

MARKER = '# KODIPERSONAL_FOR_YOU_V1'
MODULE = 'tmdbhelper.lib.items.kodipersonal_rows'
CONTAINER = 'resources/tmdbhelper/lib/items/container.py'
ROUTER = 'resources/tmdbhelper/lib/items/router.py'
PLAYER = 'resources/tmdbhelper/lib/script/method/play_player.py'
HOOK = 'resources/tmdbhelper/lib/items/kodipersonal_rows.py'
PATCHES = {
    CONTAINER: (
        ('            addDirectoryItems(self.handle, items)',
         f'''            {MARKER}
            try:
                from {MODULE} import decorate_native
                items = decorate_native(self.paramstring, items)
            except Exception:
                pass
            addDirectoryItems(self.handle, items)'''),),
    ROUTER: (
        ('        self.params.update(self.configure_paths(secondary_params))',
         f'''        self.params.update(self.configure_paths(secondary_params))
        {MARKER}
        # Do not send local marker parameters to TMDbHelper's providers.
        for kp_key in ('kp_row', 'kp_token', 'kp_show', 'kp_catalog'):
            self.params.pop(kp_key, None)'''),
        ('        from tmdbhelper.lib.items.routes import get_container',
         f'''        {MARKER}
        try:
            from {MODULE} import verify_native_catalog
            if not verify_native_catalog(self.paramstring):
                if self.handle != -1:
                    from xbmcplugin import endOfDirectory
                    endOfDirectory(self.handle, succeeded=False)
                return
        except Exception:
            pass
        from tmdbhelper.lib.items.routes import get_container'''),
        ('        from tmdbhelper.lib.script.method.play_player import play_player',
         f'''        {MARKER}
        try:
            from {MODULE} import note_native_play
            note_native_play(self.paramstring, self.params)
        except Exception:
            pass
        from tmdbhelper.lib.script.method.play_player import play_player'''),),
    PLAYER: (
        ('def play_player(ignore_default=False, allow_playlist=True, **kwargs):',
         f'''def play_player(ignore_default=False, allow_playlist=True, **kwargs):
    {MARKER}
    try:
        from {MODULE} import note_focused_play
        note_focused_play(kwargs)
    except Exception:
        pass'''),),
}


def _atomic(path, content):
    fd, name = tempfile.mkstemp(prefix=path.name + '.kp-', dir=str(path.parent))
    try:
        with os.fdopen(fd, 'wb') as f:
            f.write(content)
        os.replace(name, path)
    finally:
        if os.path.exists(name):
            os.unlink(name)


def plan(root):
    result = {}
    for rel, edits in PATCHES.items():
        path = Path(root) / rel
        text = path.read_text(encoding='utf-8')
        if text.count(MARKER) == len(edits):
            if not all(replacement in text for _, replacement in edits):
                return None
            continue
        if MARKER in text:
            return None
        for anchor, replacement in edits:
            if text.count(anchor) != 1:
                return None
            text = text.replace(anchor, replacement, 1)
        compile(text, str(path), 'exec')
        result[path] = text.encode('utf-8')
    return result


def ready(root):
    try:
        return plan(root) == {} and (Path(root) / HOOK).read_bytes() == Path(__file__).with_name('autoplay_rows.py').read_bytes()
    except (OSError, ValueError, SyntaxError):
        return False


def apply(root):
    """Validate all anchors before changing any file. Roll back changed paths on failure."""
    try:
        changes = plan(root)
        if changes is None:
            return False, False
        hook = Path(root) / HOOK
        payload = Path(__file__).with_name('autoplay_rows.py').read_bytes()
        compile(payload, str(hook), 'exec')
        if not hook.exists() or hook.read_bytes() != payload:
            changes = {hook: payload, **changes}
        if not changes:
            return True, False
        old = {path: path.read_bytes() if path.exists() else None for path in changes}
        written = []
        try:
            for path, data in changes.items():
                if path != hook and not path.with_name(path.name + '.kp-for-you.bak').exists():
                    shutil.copy2(path, path.with_name(path.name + '.kp-for-you.bak'))
                _atomic(path, data)
                written.append(path)
            for path in written:
                cache = path.parent / '__pycache__'
                for bytecode in cache.glob(path.stem + '.*.pyc'):
                    bytecode.unlink(missing_ok=True)
        except OSError:
            for path in reversed(written):
                if old[path] is None:
                    path.unlink(missing_ok=True)
                else:
                    _atomic(path, old[path])
            return False, False
        return True, True
    except (OSError, ValueError, SyntaxError):
        return False, False
