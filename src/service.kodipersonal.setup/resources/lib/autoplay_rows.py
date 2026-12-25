"""For You provenance contract shared by setup and TMDbHelper's native listing hook.

Only local, bounded, expiring row snapshots are stored. No account data, URL
credentials, provider tokens or copied playback files are stored.
"""
import json
import os
import pathlib
import re
import secrets
import tempfile
import time
from urllib.parse import parse_qsl, urlencode, urlsplit, unquote_plus

TMDBH = 'plugin.video.themoviedb.helper'
BASE = 'plugin://' + TMDBH + '/'
ROW_ROUTES = {
    'continue': ('trakt_ondeck', 'tv'),
    'upnext': ('trakt_nextepisodes', 'tv'),
    'calendar': ('trakt_calendar', 'tv'),
    'watchlist': ('trakt_watchlist', 'both'),
}
ROW_LABELS = {'continue': 'Continue Watching', 'upnext': 'Up Next',
              'calendar': 'New From My Shows', 'watchlist': 'Watchlist'}
KEYS = ('kp_row', 'kp_token', 'kp_show', 'kp_catalog')
INTENT_PROPERTY = 'KODIPersonal.ForYou.PlayIntent'
CATALOG_PROPERTY = 'KODIPersonal.ForYou.CatalogProof'
ROW_TTL = 86400
INTENT_TTL = 150
MAX_SNAPSHOTS = 64
MAX_ITEMS = 250
TOKEN_RE = re.compile(r'^[a-f0-9]{32}$')
ID_RE = re.compile(r'^[1-9][0-9]{0,11}$')


def query(path):
    if not isinstance(path, str):
        return {}
    try:
        if path.startswith('plugin://'):
            parts = urlsplit(path)
            if parts.netloc != TMDBH:
                return {}
            path = parts.query
        return dict(parse_qsl(path.lstrip('?').split('&&', 1)[0], keep_blank_values=True))
    except ValueError:
        return {}


def show_id(value):
    value = str(value or '')
    return value if ID_RE.fullmatch(value) else ''


def number(value):
    try:
        n = int(value)
        return n if n >= 0 else None
    except (ValueError, TypeError):
        return None


def marked_url(path, **fields):
    parts = urlsplit(path)
    if parts.scheme != 'plugin' or parts.netloc != TMDBH:
        return path
    # TMDbHelper supports opaque secondary paths after "&&"; preserve them,
    # and all existing parameter spelling/encoding, rather than normalizing.
    primary, sep, secondary = parts.query.partition('&&')
    retained = [part for part in primary.split('&') if part and
                unquote_plus(part.partition('=')[0]) not in KEYS]
    retained.append(urlencode(fields))
    base = path.split('?', 1)[0].split('#', 1)[0]
    return base + '?' + '&'.join(retained) + (sep + secondary if sep else '') + (
        '#' + parts.fragment if parts.fragment else '')


def row_for_path(path):
    params = query(path)
    row = params.get('kp_row')
    if row in ROW_ROUTES and ROW_ROUTES[row] == (params.get('info'), params.get('tmdb_type')):
        return row
    return None


def mark_menu(data, enabled):
    """Only the four native For You row paths; mixed Watchlist movies stay native."""
    if not enabled:
        return data
    widgets = json.loads(data)
    for widget in widgets:
        params = query(widget.get('path', ''))
        row = next((r for r, keys in ROW_ROUTES.items()
                    if keys == (params.get('info'), params.get('tmdb_type'))), None)
        if row and 'kp_row' not in params:
            # Preserve the embedded Kodi $INFO expression byte-for-byte.
            widget['path'] += '&kp_row=' + row
    return json.dumps(widgets, ensure_ascii=False, indent=4).encode('utf-8')


class RowStore:
    def __init__(self, root, clock=time.time):
        self.root = pathlib.Path(root)
        self.clock = clock

    @staticmethod
    def valid_token(token):
        return isinstance(token, str) and TOKEN_RE.fullmatch(token) is not None

    def put(self, row, shows):
        if row not in ROW_ROUTES or not shows or len(shows) > MAX_ITEMS:
            return None
        self.root.mkdir(parents=True, exist_ok=True)
        token = secrets.token_hex(16)
        payload = {'row': row, 'created': self.clock(), 'shows': shows}
        with tempfile.NamedTemporaryFile('w', dir=self.root, prefix='.row-', delete=False,
                                         encoding='utf-8') as f:
            temp = f.name
            json.dump(payload, f, ensure_ascii=False, separators=(',', ':'))
        try:
            os.replace(temp, self.root / (token + '.json'))
        finally:
            if os.path.exists(temp):
                os.unlink(temp)
        self.cleanup()
        return token

    def get(self, token):
        if not self.valid_token(token):
            return None
        try:
            path = self.root / (token + '.json')
            if path.stat().st_size > 128000:
                return None
            data = json.loads(path.read_text(encoding='utf-8'))
            age = self.clock() - float(data['created'])
            if not 0 <= age <= ROW_TTL or data['row'] not in ROW_ROUTES:
                return None
            shows = data['shows']
            if not isinstance(shows, list) or not 1 <= len(shows) <= MAX_ITEMS:
                return None
            ids = set()
            for show in shows:
                ident = show_id(show.get('id'))
                if not ident or ident in ids or not isinstance(show.get('title'), str) or not show['title']:
                    return None
                ids.add(ident)
            return data
        except (OSError, ValueError, TypeError, KeyError, AttributeError):
            return None

    def cleanup(self):
        try:
            paths = sorted((p for p in self.root.glob('*.json') if self.valid_token(p.stem)),
                           key=lambda p: p.stat().st_mtime, reverse=True)
            for i, p in enumerate(paths):
                if i >= MAX_SNAPSHOTS or self.clock() - p.stat().st_mtime > ROW_TTL:
                    try:
                        p.unlink()
                    except OSError:
                        pass
        except OSError:
            pass


def _item_show(url, item):
    """Use the actual native URL's show-level id, never an episode's TMDb id."""
    params = query(url)
    sid = show_id(params.get('tmdb_id'))
    if params.get('tmdb_type') != 'tv' or not sid or not url.startswith(BASE):
        return None
    try:
        tag = item.getVideoInfoTag()
        media = tag.getMediaType()
        if media not in ('tvshow', 'season', 'episode'):
            return None
        explicit = show_id(tag.getUniqueID('tvshow.tmdb') or tag.getUniqueID('tmdb_tvshow'))
        if explicit and explicit != sid:
            return None
        title = tag.getTVShowTitle() if media != 'tvshow' else tag.getTitle()
        if not title:
            return None
        return {'id': sid, 'title': str(title)[:300]}
    except (AttributeError, RuntimeError, TypeError):
        return None


def _set_path(item, original, marked):
    item.setPath(marked)
    # Kodi/AF3 info-dialog play actions may use the video tag's filename/path,
    # not just the directory tuple. Preserve genuinely different local paths.
    try:
        tag = item.getVideoInfoTag()
        if tag.getFilenameAndPath() in ('', original):
            tag.setFilenameAndPath(marked)
            tag.setPath(marked)
    except (AttributeError, RuntimeError):
        pass


def decorate(paramstring, tuples, store):
    """Keep native list items, all art/properties/context actions and folder flags.

    A snapshot token follows the selected same-show URL through subsequent
    details/seasons/episodes directories. New list loads make separate tokens.
    """
    params = query(paramstring)
    row = row_for_path(paramstring)
    token = params.get('kp_token')
    selected = show_id(params.get('kp_show'))
    if not row and (not token or not selected):
        return tuples
    entries = [(url, item, folder, _item_show(url, item)) for url, item, folder in tuples]
    if row:
        shows, seen = [], set()
        for url, item, folder, show in entries:
            # If a real series card cannot be identified, the whole row is
            # unsafe to advance. Do not silently omit it and skip ahead.
            try:
                media = item.getVideoInfoTag().getMediaType()
            except (AttributeError, RuntimeError):
                media = ''
            if not show and (media in ('tvshow', 'season', 'episode') or
                             (query(url).get('tmdb_type') == 'tv' and query(url).get('tmdb_id'))):
                return tuples
            if show and show['id'] not in seen:
                seen.add(show['id'])
                shows.append(show)
        token = store.put(row, shows)
        if not token:
            return tuples
    else:
        parent = store.get(token)
        if not parent or selected not in {s['id'] for s in parent['shows']}:
            return tuples
        if show_id(params.get('tmdb_id')) != selected:
            return tuples
    result = []
    for url, item, folder, show in entries:
        if show and (row or show['id'] == selected):
            marked = marked_url(url, kp_token=token, kp_show=show['id'])
            # Neither clone nor reconstruct a native ListItem.
            _set_path(item, url, marked)
            result.append((marked, item, folder))
        elif row and url.startswith(BASE) and query(url).get('info') == ROW_ROUTES[row][0] and query(url).get('tmdb_type') == ROW_ROUTES[row][1] and folder:
            # A native next-page item gets a new snapshot for its displayed page.
            marked = marked_url(url, kp_row=row)
            _set_path(item, url, marked)
            result.append((marked, item, folder))
        else:
            result.append((url, item, folder))
    return result


def play_intent(paramstring, params, store, clock=time.time):
    raw = query(paramstring)
    token, sid = raw.get('kp_token'), show_id(raw.get('kp_show'))
    if not token or not sid or params.get('tmdb_type') != 'tv' or show_id(params.get('tmdb_id')) != sid:
        return None
    snapshot = store.get(token)
    if not snapshot or sid not in {s['id'] for s in snapshot['shows']}:
        return None
    season, episode = number(params.get('season')), number(params.get('episode'))
    if (season is None) != (episode is None) or episode == 0:
        return None
    return {'token': token, 'id': sid, 'season': season, 'episode': episode,
            'created': clock()}


def runtime_store():
    import xbmcvfs
    return RowStore(xbmcvfs.translatePath('special://profile/addon_data/service.kodipersonal.setup/for_you_rows/'))


def verify_native_catalog(paramstring):
    """Service-owned episode lookups require a current watched-sync proof.

    TMDbHelper 6.22.x sync() returns True only when its requested field sync
    is current; use its normal freshness policy (never force refresh). An
    authenticated-looking timestamp alone does not prove sync succeeded.
    No ordinary widget listing is affected.
    """
    params = query(paramstring)
    request = params.get('kp_catalog')
    if not request:
        return True
    try:
        import xbmcgui
        w = xbmcgui.Window(10000)
        if (not RowStore.valid_token(request) or params.get('info') != 'episodes'
                or params.get('tmdb_type') != 'tv' or not show_id(params.get('tmdb_id'))
                or number(params.get('season')) is None):
            return False
        from tmdbhelper.lib.sync.datasync import SyncDataFactory
        from tmdbhelper.lib.addon.plugin import get_setting
        if not get_setting('trakt_watchedindicators') or get_setting('sync_provider_watched', 'str') != 'trakt':
            return False
        data = SyncDataFactory()
        sync_type = data.routes.get('plays')
        if not sync_type or data.get_sync_provider(sync_type) is None:
            return False
        if data.sync('show', ('plays',), forced=False) is not True:
            return False
        w.setProperty(CATALOG_PROPERTY, request)
        return True
    except Exception:
        return False


def decorate_native(paramstring, tuples):
    # Invoke ONLY for explicit provenance; upstream behaviour otherwise unchanged.
    try:
        return decorate(paramstring, tuples, runtime_store())
    except Exception:
        return tuples


def note_native_play(paramstring, params):
    """Called only at actual playback dispatch, not focus or row loading."""
    try:
        import xbmcgui
        window = xbmcgui.Window(10000)
        intent = play_intent(paramstring, params, runtime_store())
        if intent:
            window.setProperty(INTENT_PROPERTY, json.dumps(intent, separators=(',', ':')))
        else:
            window.clearProperty(INTENT_PROPERTY)
    except Exception:
        pass


def note_focused_play(params):
    """Support script Play from an actual focused, tokenized episode.

    Native AF3 uses the ListItem path for its play actions; some info/context
    paths call the helper script directly. Never infer from title or focus
    alone: an explicit token and exact ID/episode coordinates are mandatory.
    """
    try:
        import xbmc
        import xbmcgui
        window = xbmcgui.Window(10000)
        # Router always passes handle (including None for RunPlugin). Its
        # explicit intent wins over a still-focused card from another row.
        if 'handle' in params and read_intent(window.getProperty(INTENT_PROPERTY)):
            return
        for label in ('ListItem.FileNameAndPath', 'ListItem.FolderPath'):
            path = xbmc.getInfoLabel(label)
            raw = query(path)
            season, episode = number(params.get('season')), number(params.get('episode'))
            if not path or season is None or episode is None:
                continue
            if (number(raw.get('season')), number(raw.get('episode'))) != (season, episode):
                continue
            intent = play_intent(path, params, runtime_store())
            if intent:
                window.setProperty(INTENT_PROPERTY, json.dumps(intent, separators=(',', ':')))
                return
        window.clearProperty(INTENT_PROPERTY)
    except Exception:
        pass


def read_intent(raw, clock=time.time):
    try:
        data = json.loads(raw)
        if not RowStore.valid_token(data['token']) or not show_id(data['id']):
            return None
        if not 0 <= clock() - float(data['created']) <= INTENT_TTL:
            return None
        season, episode = data['season'], data['episode']
        if (season is None) != (episode is None) or (season is not None and
                (number(season) != season or number(episode) != episode or episode == 0)):
            return None
        return data
    except (ValueError, KeyError, TypeError):
        return None
