"""Pure planning logic for an immutable For You source row.

A successful, nonempty season manifest and complete episode listings are
required before declaring a show caught up. Failed/unknown data is NOT empty
or watched data. The service supplies authenticated, deadline-bound reads.
"""
import datetime
from urllib.parse import urlencode

from .autoplay_rows import BASE, number, query, show_id

PROPS = ['showtitle', 'season', 'episode', 'uniqueid', 'title', 'firstaired', 'premiered', 'file', 'playcount']


class UnknownData(Exception):
    pass


def norm(value):
    return ''.join(ch for ch in (value or '').lower() if ch.isalnum())


def catalog_path(info, sid, season=None):
    params = {'info': info, 'tmdb_type': 'tv', 'tmdb_id': sid}
    if season is not None:
        params['season'] = season
    return BASE + '?' + urlencode(params)


def _matching_id(item, sid, params):
    uid = item.get('uniqueid') or {}
    explicit = show_id(uid.get('tvshow.tmdb') or uid.get('tmdb_tvshow'))
    path_id = show_id(params.get('tmdb_id')) if params.get('tmdb_type') == 'tv' else ''
    return bool((path_id == sid or explicit == sid) and
                (not path_id or path_id == sid) and (not explicit or explicit == sid))


def _date(value):
    try:
        return datetime.date.fromisoformat(value[:10]) if isinstance(value, str) and len(value) >= 10 else None
    except ValueError:
        return None


def _coordinate(item, name, params):
    raw, url = number(item.get(name)), number(params.get(name))
    if raw is not None and url is not None and raw != url:
        raise UnknownData('Conflicting episode or season identifiers.')
    return raw if raw is not None else url


class Catalog:
    """Read only actual TMDbHelper TV metadata, not the source Trakt row again."""
    def __init__(self, read, authorized, today=None):
        self.read = read
        self.authorized = authorized
        self.today = today or datetime.date.today()

    def _list(self, info, sid, season=None):
        if not self.authorized():
            raise UnknownData('Trakt watch status is not authenticated; reauthorize its provider.')
        data = self.read(catalog_path(info, sid, season))
        if not isinstance(data, list) or not data:
            raise UnknownData('Episode or season catalog unavailable; stopping without changing rows.')
        if not self.authorized():
            raise UnknownData('Trakt authorization became unavailable.')
        return data

    def seasons(self, show, current=None):
        sid = show['id']
        items = self._list('seasons', sid)
        seasons = {}
        for item in items:
            params = query(item.get('file'))
            # Only regular season cards. Up Next, anticipated and groups are
            # synthetic rows and must not be mistaken for real seasons.
            if params.get('info') in ('sync_upnext', 'anticipated_episodes', 'episode_groups'):
                continue
            if params.get('info') not in ('episodes', 'details') or params.get('page'):
                raise UnknownData('Unexpected or paginated season listing.')
            if not _matching_id(item, sid, params):
                raise UnknownData('Season catalog belongs to an unexpected series.')
            n = _coordinate(item, 'season', params)
            if n is None:
                raise UnknownData('No season number in the catalog.')
            if n > 0 or (current and current[0] == 0):
                if n in seasons:
                    raise UnknownData('Duplicate season in listing.')
                # Native _Season exposes totalepisodes in its episode label.
                seasons[n] = number(item.get('episode'))
        if not seasons or (current and current[0] not in seasons):
            raise UnknownData('No complete season manifest for this series.')
        regular = sorted(n for n in seasons if n > 0)
        if regular and len(regular) != regular[-1]:
            raise UnknownData('Season numbers have a gap; cannot prove catch-up.')
        return sorted(seasons.items())

    def episodes(self, show, season):
        sid = show['id']
        items = self._list('episodes', sid, season)
        found = {}
        for item in items:
            params = query(item.get('file'))
            # A pagination/folder/synthetic record is not usable episode data.
            if params.get('info') not in ('play', 'details'):
                raise UnknownData('Unexpected entry in episode listing.')
            if not _matching_id(item, sid, params):
                raise UnknownData('Episode listing belongs to an unexpected series.')
            if item.get('showtitle') and norm(item['showtitle']) != norm(show['title']):
                raise UnknownData('Episode listing has a conflicting series title.')
            s, e = _coordinate(item, 'season', params), _coordinate(item, 'episode', params)
            if s != season or not e or e in found:
                raise UnknownData('Incomplete or ambiguous episode sequence.')
            count = number(item.get('playcount'))
            if count is None:
                raise UnknownData('Watch status is missing; cannot identify the next unwatched episode.')
            aired = _date(item.get('firstaired')) or _date(item.get('premiered'))
            found[e] = {'id': sid, 'title': show['title'], 'season': s, 'episode': e,
                        'aired': aired, 'playcount': count}
        seq = sorted(found)
        if not seq or len(seq) != seq[-1]:
            raise UnknownData('Episode numbers have a gap; cannot prove catch-up.')
        return [found[e] for e in seq]

    def next_episode(self, show, after=None, completed=frozenset()):
        seasons = self.seasons(show, after)
        for season, expected_count in seasons:
            if after and season < after[0]:
                continue
            episodes = self.episodes(show, season)
            if expected_count and len(episodes) < expected_count:
                raise UnknownData('Season has fewer episodes than advertised.')
            if after and season == after[0] and after[1] not in {i['episode'] for i in episodes}:
                raise UnknownData('The just-finished episode is absent from the catalog.')
            for item in episodes:
                coordinate = (item['season'], item['episode'])
                if (after and coordinate <= after) or (item['id'], *coordinate) in completed:
                    continue
                if item['playcount'] > 0:
                    continue
                if item['aired'] is None:
                    raise UnknownData('An unwatched episode has no air date.')
                if item['aired'] <= self.today:
                    return {key: item[key] for key in ('id', 'title', 'season', 'episode')}
                # The entry is confirmed unaired. Inspect any later entries
                # rather than treating a future episode as a listing failure.
        return None


def choose_next(snapshot, current, catalog, visited=frozenset(), completed=frozenset(), wrap=False):
    """Return the next available episode or None upon proven end of this row.

    UnknownData always stops at the current candidate, never leaps past it.
    """
    shows = snapshot['shows']
    index = next((i for i, s in enumerate(shows) if s['id'] == current['id']), None)
    if index is None:
        raise UnknownData('The playing show is not in the captured row.')
    target = catalog.next_episode(shows[index], (current['season'], current['episode']), completed)
    if target:
        return target
    later = shows[index + 1:]
    if wrap:
        later = later + shows[:index]
    for show in later:
        if show['id'] in visited:
            continue
        target = catalog.next_episode(show, completed=completed)
        if target:
            return target
    return None
