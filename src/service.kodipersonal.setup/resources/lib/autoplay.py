# KODI Personal For You autoplay (0.9.12).
# The native listing hook records exact source-row order; never re-list the
# source row. All catalog I/O is single-worker, deadline-bound from the service
# loop's perspective. No playback is started with PlayMedia.
import secrets
import threading
import time
from collections import deque
from urllib.parse import urlencode

import xbmc
import xbmcgui

from . import autoplay_rows as rows
from .autoplay_plan import Catalog, UnknownData, PROPS, choose_next, norm

QUIET_SECONDS = 8
MAX_WAIT_SECONDS = 60
START_WATCHDOG_SECONDS = 90
PLAN_TIMEOUT = 100
CALL_TIMEOUT = 25
STILL_WATCHING_TIMEOUT_MS = 60000
AUTH = 'TMDbHelper.TraktIsAuth'
AUTH_ATTEMPTS = 'TMDbHelper.TraktRefreshAttempts'


class _Player(xbmc.Player):
    def __init__(self, owner):
        super().__init__()
        self.owner = owner
        self.dummy = False
        self.last_dummy_end = -1000

    def onAVStarted(self):
        # TMDbHelper deliberately resolves certain external players through
        # its own short dummy.mp4 before Red Light starts the real stream.
        # Capture the file NOW (it may already be gone by the next tick).
        try:
            path = self.getPlayingFile().replace(chr(92), '/').lower()
            self.dummy = path.endswith('/plugin.video.themoviedb.helper/resources/dummy.mp4')
        except Exception:
            self.dummy = False
        if not self.dummy:
            self.last_dummy_end = -1000
            self.owner.events.append(('started', self.owner.clock(), self.owner._actual(), self.owner._take_intent()))

    def _finish(self, kind):
        stamp = self.owner.clock()
        if self.dummy:
            self.last_dummy_end = stamp
        elif stamp - self.last_dummy_end > 2:
            self.owner.events.append((kind, stamp, None, None))
        self.dummy = False

    def onPlayBackEnded(self):
        self._finish('ended')

    def onPlayBackStopped(self):
        self._finish('stopped')

    def onPlayBackError(self):
        self._finish('stopped')


def matching_episode(actual, target, snapshot):
    if not actual or not target or actual['season'] != target['season'] or actual['episode'] != target['episode']:
        return False
    if actual.get('id'):
        return actual['id'] == target['id']
    # Red Light may expose the episode TMDb id in "tmdb", NOT show id.
    # Require an unambiguous title within the exact frozen source row instead.
    title = norm(actual.get('title'))
    candidates = [s for s in snapshot['shows'] if norm(s['title']) == title]
    return bool(title and len(candidates) == 1 and candidates[0]['id'] == target['id'])


def anchored_episode(actual, intent, snapshot):
    if not actual or not intent or not snapshot:
        return None
    show = next((s for s in snapshot['shows'] if s['id'] == intent['id']), None)
    if not show:
        return None
    target = {'id': show['id'], 'title': show['title'],
              'season': intent['season'] if intent['season'] is not None else actual['season'],
              'episode': intent['episode'] if intent['episode'] is not None else actual['episode']}
    return target if matching_episode(actual, target, snapshot) else None


def adjacent(current, actual, snapshot):
    if not current or not actual:
        return None
    s, e = current['season'], current['episode']
    coord = (actual['season'], actual['episode'])
    if coord not in ((s, e + 1), (s + 1, 1)):
        return None
    target = dict(current, season=coord[0], episode=coord[1])
    return target if matching_episode(actual, target, snapshot) else None


class _Job:
    """At most one catalog worker. Late results are discarded after cancel/expiry."""
    def __init__(self, work, clock):
        self.cancelled = threading.Event()
        self.deadline = clock() + PLAN_TIMEOUT
        self.finished = False
        self.result = None
        self.error = None

        def run():
            try:
                self.result = work(self.cancelled, self.deadline)
            except UnknownData as exc:
                self.error = str(exc)  # fixed local diagnostic only
            except Exception:
                self.error = 'Catalog lookup failed; autoplay stopped safely.'
            finally:
                self.finished = True

        self.thread = threading.Thread(target=run, name='kp-for-you-plan', daemon=True)
        self.thread.start()


class UpNextAutoplay:
    """Existing service class name retained for backwards compatibility."""
    def __init__(self, addon, log, jsonrpc, monitor, clock=time.monotonic,
                 store=None):
        self.addon, self.log, self.jsonrpc, self.monitor = addon, log, jsonrpc, monitor
        self.clock = clock
        self.store = store or rows.runtime_store()
        self.events = deque()
        self.player = _Player(self)
        self.current = None
        self.snapshot = None
        self.token = None
        self.completed = set()
        self.visited = set()
        self.chain = 0
        self.pending_end = None
        self.expected = None
        self.fired_at = None
        self.job = None
        self.job_active = False
        self.prompt = None
        self.pending_start = None
        self.saw_busy = False
        self.busy_cleared_at = None
        self.log('Autoplay: For You row monitor ready; no periodic Trakt row listings.')

    def _setting(self, kind, key, default):
        try:
            return getattr(self.addon, 'getSetting' + kind)(key)
        except Exception:
            return default

    def _enabled(self):
        return self._setting('Bool', 'autoplay_enabled', True)

    def _countdown(self):
        return max(3, min(60, self._setting('Int', 'autoplay_countdown', 10)))

    def _chain_limit(self):
        return max(1, min(20, self._setting('Int', 'autoplay_chain_limit', 3)))

    def _wrap(self):
        return self._setting('Bool', 'autoplay_wrap', False)

    def _cancel_work(self):
        if self.job:
            self.job.cancelled.set()
        self.job_active = False
        if self.prompt:
            p, self.prompt = self.prompt, None
            if p.get('dialog'):
                try:
                    p['dialog'].close()
                except Exception:
                    pass
            # A still-watching prompt may still be visible, but its result will
            # never start a new play after this cancellation.
        self.pending_end = None

    def _reset(self, message=None):
        self._cancel_work()
        self.current = self.snapshot = self.token = self.expected = self.fired_at = None
        self.pending_start = None
        self.saw_busy = False
        self.busy_cleared_at = None
        self.completed.clear()
        self.visited.clear()
        self.chain = 0
        if message:
            self.log('Autoplay: ' + message)

    def close(self):
        self._reset()
        self.events.clear()
        try:
            xbmcgui.Window(10000).clearProperty(rows.INTENT_PROPERTY)
        except Exception:
            pass

    def _take_intent(self):
        try:
            w = xbmcgui.Window(10000)
            value = w.getProperty(rows.INTENT_PROPERTY)
            w.clearProperty(rows.INTENT_PROPERTY)
            return rows.read_intent(value)
        except Exception:
            return None

    def _actual(self):
        """Quick native player metadata only; never query a plugin on AV start."""
        try:
            tag = self.player.getVideoInfoTag()
            season, episode = rows.number(tag.getSeason()), rows.number(tag.getEpisode())
            title = tag.getTVShowTitle()
            if not title or season is None or episode is None or episode < 1:
                return None
            sid = rows.show_id(tag.getUniqueID('tvshow.tmdb') or tag.getUniqueID('tmdb_tvshow'))
            return {'id': sid, 'title': title, 'season': season, 'episode': episode}
        except Exception:
            return None

    def _started(self, stamp, actual, intent):
        if not actual:
            # Some Red Light starts report metadata after the first AV event.
            # Queue a bounded retry; never mistake a movie for a series.
            self.pending_start = {'stamp': stamp, 'intent': intent, 'until': self.clock() + 5}
            pending = self.pending_end
            self._cancel_work()
            self.pending_end = pending
            return
        self._accept_start(stamp, intent, actual)

    def _accept_start(self, stamp, intent, actual):
        self.pending_start = None
        # First classify OUR exact RunPlugin target (not merely a time window).
        if (self.expected and self.snapshot and self.fired_at is not None
                and 0 <= stamp - self.fired_at <= START_WATCHDOG_SECONDS
                and matching_episode(actual, self.expected, self.snapshot)
                and (not intent or intent['token'] == self.token)):
            target = self.expected
            self._cancel_work()
            self.expected = self.fired_at = None
            self.current = target
            self.visited.add(target['id'])
            self.log('Autoplay: verified requested episode started; frozen row retained.')
            return
        # Red Light can start the next episode before the fallback's quiet
        # period ends, including while a lookup or countdown is in progress.
        # Only after a natural end, and only an exact same-show successor.
        if ((not intent or intent['token'] == self.token) and self.snapshot
                and self.current and self.pending_end is not None
                and 0 <= stamp - self.pending_end <= MAX_WAIT_SECONDS + PLAN_TIMEOUT):
            target = adjacent(self.current, actual, self.snapshot)
            if (not target and self.job_active and self.job and self.job.finished
                    and not self.job.error and self.job.result
                    and self.job.result['id'] == self.current['id']
                    and matching_episode(actual, self.job.result, self.snapshot)):
                target = self.job.result
            if target:
                self._cancel_work()
                self.expected = self.fired_at = None
                self.current = target
                self.chain += 1
                self.log('Autoplay: verified same-series Red Light handoff; original row retained.')
                return
        if intent:
            snapshot = self.store.get(intent['token'])
            target = anchored_episode(actual, intent, snapshot)
            if target:
                self._reset()
                self.snapshot, self.token, self.current = snapshot, intent['token'], target
                self.visited.add(target['id'])
                self.log('Autoplay: captured {} order ({} unique series).'.format(
                    rows.ROW_LABELS[snapshot['row']], len(snapshot['shows'])))
                return
        self._reset('Playback is not a verified For You continuation; no row inferred.')

    def _ended(self, stamp):
        if not self.current or not self.snapshot or not self._enabled() or self.pending_start:
            self._reset()
            return
        self.completed.add((self.current['id'], self.current['season'], self.current['episode']))
        self.pending_end = stamp
        self.saw_busy = False
        self.busy_cleared_at = None
        self.log('Autoplay: natural end in {}; waiting for Red Light.'.format(
            rows.ROW_LABELS[self.snapshot['row']]))

    def _authorized(self):
        try:
            w = xbmcgui.Window(10000)
            return float(w.getProperty(AUTH)) > time.time() and int(w.getProperty(AUTH_ATTEMPTS) or '0') == 0
        except (ValueError, TypeError, RuntimeError):
            return False

    def _busy(self):
        return any(xbmc.getCondVisibility('Window.IsActive({})'.format(w)) for w in
                   ('busydialog', 'busydialognocancel', 'progressdialog', 'extendedprogressdialog'))

    def _playing(self):
        try:
            return self.player.isPlaying()
        except Exception:
            return False

    def _read(self, path, cancelled, deadline):
        start = self.clock()
        if cancelled.is_set() or start >= deadline:
            raise UnknownData('Catalog lookup was cancelled or expired.')
        proof = None
        if rows.query(path).get('info') == 'episodes':
            # Require a fresh request-specific proof from native TMDbHelper
            # sync, not just Kodi's default zero playcount or token expiry.
            proof = secrets.token_hex(16)
            path = rows.marked_url(path, kp_catalog=proof)
            xbmcgui.Window(10000).clearProperty(rows.CATALOG_PROPERTY)
        result = self.jsonrpc('Files.GetDirectory', {'directory': path, 'media': 'video',
                              'properties': PROPS})
        if proof:
            window = xbmcgui.Window(10000)
            confirmed = window.getProperty(rows.CATALOG_PROPERTY) == proof
            if confirmed:
                window.clearProperty(rows.CATALOG_PROPERTY)
            if not confirmed:
                raise UnknownData('TMDb Helper watched sync was not confirmed current; stopping safely.')
        if cancelled.is_set() or self.clock() >= deadline or self.clock() - start > CALL_TIMEOUT:
            raise UnknownData('Catalog response arrived too late.')
        if not isinstance(result, dict) or 'error' in result:
            raise UnknownData('TMDb Helper could not list its episode catalog; no cross-series jump.')
        data = result.get('result')
        if not isinstance(data, dict) or not isinstance(data.get('files'), list):
            raise UnknownData('TMDb Helper did not return reliable catalog data.')
        files = data['files']
        limits = data.get('limits') or {}
        if (limits.get('start', 0) != 0 or limits.get('total', len(files)) != len(files)
                or limits.get('end', len(files)) != len(files)):
            raise UnknownData('Catalog listing is incomplete or paginated.')
        return files

    def _start_plan(self):
        if self.job and not self.job.finished:
            self._reset('A previous catalog request is still running; stopping safely.')
            return
        snap, current = self.snapshot, dict(self.current)
        visited, completed, wrap = frozenset(self.visited), frozenset(self.completed), self._wrap()
        def work(cancelled, deadline):
            catalog = Catalog(lambda path: self._read(path, cancelled, deadline), self._authorized)
            return choose_next(snap, current, catalog, visited, completed, wrap)
        self.job = _Job(work, self.clock)
        self.job_active = True

    def _label(self, item):
        return '{} S{:02d}E{:02d}'.format(item['title'], item['season'], item['episode'])

    def _begin_prompt(self, target):
        self.log('Autoplay: next in {}: {}.'.format(rows.ROW_LABELS[self.snapshot['row']], self._label(target)))
        if self.chain >= self._chain_limit():
            # Kodi's modal dialog runs in a helper thread; a late answer is
            # ignored after stop, new playback, abort, or any reset.
            box = {'target': target, 'done': False, 'approved': False,
                   'until': self.clock() + STILL_WATCHING_TIMEOUT_MS / 1000}
            self.prompt = box
            def ask():
                try:
                    box['approved'] = xbmcgui.Dialog().yesno(
                        'Still watching?', 'Up next: ' + self._label(target),
                        nolabel='Stop', yeslabel='Keep watching',
                        autoclose=STILL_WATCHING_TIMEOUT_MS)
                finally:
                    box['done'] = True
            threading.Thread(target=ask, name='kp-still-watching', daemon=True).start()
        else:
            dialog = xbmcgui.DialogProgress()
            dialog.create('Up next', self._label(target))
            start = self.clock()
            self.prompt = {'target': target, 'dialog': dialog, 'start': start,
                           'until': start + self._countdown()}

    def _poll_prompt(self):
        p = self.prompt
        if p.get('dialog'):
            d = p['dialog']
            if d.iscanceled():
                self._reset('Countdown cancelled.')
                return
            remaining = max(0, p['until'] - self.clock())
            total = p['until'] - p['start']
            d.update(min(100, int(100 * (1 - remaining / total))),
                     '{}[CR]Playing in {}s. Cancel to stop.'.format(self._label(p['target']), int(remaining + .999)))
            if remaining > 0:
                return
            d.close()
        elif self.clock() >= p['until']:
            self._reset('Still-watching prompt expired.')
            return
        elif not p.get('done'):
            return
        elif not p.get('approved'):
            self._reset('Still watching was not confirmed.')
            return
        else:
            self.chain = 0
        self.prompt = None
        if (self._playing() or self._busy() or self.events
                or self.monitor.abortRequested() or not self._enabled()):
            self._reset('Playback or cancellation superseded the fallback.')
            return
        if not self._authorized():
            self._reset('Trakt authorization unavailable before launch; stopped.')
            return
        self._play(p['target'])

    def _play(self, target):
        params = {'info': 'play', 'tmdb_type': 'tv', 'tmdb_id': target['id'],
                  'season': target['season'], 'episode': target['episode']}
        url = rows.marked_url(rows.BASE + '?' + urlencode(params), kp_token=self.token, kp_show=target['id'])
        self.expected, self.fired_at, self.pending_end = target, self.clock(), None
        self.chain += 1
        self.log('Autoplay: dispatching {} via nonblocking RunPlugin.'.format(self._label(target)))
        xbmc.executebuiltin('RunPlugin({})'.format(url))

    def _watchdog(self):
        if self.expected is None or self.fired_at is None or self.clock() - self.fired_at < START_WATCHDOG_SECONDS:
            return
        self._take_intent()
        self._reset('Requested playback did not start; turning autoplay off.')
        try:
            self.addon.setSettingBool('autoplay_enabled', False)
        except Exception:
            pass
        xbmcgui.Dialog().notification('KODI Personal', 'Autoplay could not start the next episode and is now off.',
                                      xbmcgui.NOTIFICATION_WARNING, 8000)

    def tick(self):
        while self.events:
            kind, stamp, actual, intent = self.events.popleft()
            if kind == 'started':
                self._started(stamp, actual, intent)
            elif kind == 'ended':
                self._ended(stamp)
            else:
                self._take_intent()
                self._reset('Stopped or playback error; no fallback.')
        if not self._enabled() or self.monitor.abortRequested():
            self._reset()
            return
        if self.pending_start:
            retry = self.pending_start
            actual = self._actual()
            if actual:
                self._accept_start(retry['stamp'], retry['intent'], actual)
            elif self.clock() >= retry['until']:
                self._reset('Unable to verify playing episode metadata; no autoplay.')
            return
        if self.expected is not None:
            self._watchdog()
            return
        if self.pending_end is None:
            return
        # If the player is already active wait for onAVStarted to identify it;
        # never send a second RunPlugin while Red Light is starting/playing.
        if self._playing():
            if self.clock() - self.pending_end > MAX_WAIT_SECONDS + PLAN_TIMEOUT:
                self._reset('Playback started without a verifiable AV event.')
            return
        if self.prompt:
            self._poll_prompt()
            return
        if self.job_active and self.job:
            if self._busy():
                self.saw_busy = True
                self.busy_cleared_at = None
            if self.clock() >= self.job.deadline:
                self._reset('Catalog timed out; no unrelated row fallback.')
                return
            if not self.job.finished:
                return
            self.job_active = False
            if self.job.error:
                self._reset(self.job.error)
                return
            if not self.job.result:
                self._reset('Original row is caught up or exhausted.')
                return
            if self.saw_busy:
                return
            self._begin_prompt(self.job.result)
            return
        waited = self.clock() - self.pending_end
        if waited > MAX_WAIT_SECONDS:
            self._reset('Red Light did not settle; no fallback.')
            return
        if self._busy():
            self.saw_busy = True
            self.busy_cleared_at = None
            return
        if self.saw_busy:
            # Allow a delayed real stream after the scraper dialog closes. If
            # the dialog was cancelled, never make a second unsolicited launch.
            if self.busy_cleared_at is None:
                self.busy_cleared_at = self.clock()
            if self.clock() - self.busy_cleared_at >= 15:
                self._reset('Playback handoff dialog ended without a verified start.')
            return
        if waited >= QUIET_SECONDS:
            self._start_plan()
