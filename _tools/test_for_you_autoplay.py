"""Dummy-only native list/navigation, TMDb catalog and Red Light state fixtures."""
import datetime as dt
import importlib
import json
import pathlib
import sys
import tempfile
import threading
import time
import types
import unittest
from unittest.mock import patch
from urllib.parse import urlencode

ROOT = pathlib.Path(__file__).resolve().parents[1]
ADDON = ROOT / 'src/service.kodipersonal.setup'
sys.path.insert(0, str(ADDON))
from resources.lib import autoplay_rows as rows, autoplay_plan as plan, autoplay_bridge as bridge

TODAY = dt.date(2026, 12, 25)
A, B, C = ({'id': '101', 'title': 'Series A'}, {'id': '102', 'title': 'Series B'},
           {'id': '103', 'title': 'Series C'})
SNAP = {'row': 'continue', 'shows': [A, B, C]}


def url(info, sid, media='tv', **kwargs):
    return rows.BASE + '?' + urlencode(dict(info=info, tmdb_type=media, tmdb_id=sid, **kwargs))


def target(show, s, e):
    return dict(show, season=s, episode=e)


class FakeTag:
    def __init__(self, media='episode', show=A, s=1, e=1):
        self.media, self.show, self.s, self.e = media, show, s, e
        self.path = ''
        self.uid = {'tvshow.tmdb': show['id']} if media == 'episode' else {}
    def getMediaType(self): return self.media
    def getTVShowTitle(self): return self.show['title'] if self.media != 'movie' else ''
    def getTitle(self): return self.show['title']
    def getUniqueID(self, k): return self.uid.get(k, '')
    def getSeason(self): return self.s
    def getEpisode(self): return self.e
    def getFilenameAndPath(self): return self.path
    def setFilenameAndPath(self, p): self.path = p
    def setPath(self, p): self.path = p


class FakeItem:
    def __init__(self, path, media, show=A, s=1, e=1):
        self.path = path
        self.tag = FakeTag(media, show, s, e)
        self.tag.path = path
        self.art = {'poster': 'dummy-poster'}
        self.context_menu = ['dummy-action']
        self.resume = 123
    def getVideoInfoTag(self): return self.tag
    def setPath(self, p): self.path = p


def card(show, media='episode', s=1, e=1):
    if media == 'movie':
        path = url('play', show['id'], 'movie')
    elif media == 'tvshow':
        path = url('seasons', show['id'])
    elif media == 'season':
        path = url('episodes', show['id'], season=s)
    else:
        path = url('play', show['id'], season=s, episode=e)
    return path, FakeItem(path, media, show, s, e), media in ('tvshow', 'season')


def row_path(row):
    info, media = rows.ROW_ROUTES[row]
    return rows.BASE + '?' + urlencode(dict(info=info, tmdb_type=media, widget='true', kp_row=row))


def manifest(show, count):
    return [{'file': url('episodes', show['id'], season=s), 'season': s}
            for s in range(1, count + 1)]


def ep(show, s, e, count=0, air='2020-12-01'):
    return {'file': url('play', show['id'], season=s, episode=e),
            'season': s, 'episode': e, 'showtitle': show['title'],
            'firstaired': air, 'playcount': count}


class FixtureCatalog:
    def __init__(self):
        self.data = {}
        self.calls = []
        self.authorized = True
    def add(self, show, seasons):
        self.data[plan.catalog_path('seasons', show['id'])] = manifest(show, len(seasons))
        for s, items in enumerate(seasons, 1):
            self.data[plan.catalog_path('episodes', show['id'], s)] = items
    def read(self, path):
        self.calls.append(path)
        if path not in self.data:
            raise plan.UnknownData('Fixture listing unavailable.')
        return self.data[path]
    def catalog(self):
        return plan.Catalog(self.read, lambda: self.authorized, TODAY)


class RowsTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.store = rows.RowStore(self.tmp.name)
    def test_four_rows_and_movie_native_menu(self):
        raw = (ADDON / 'resources/menu/skinvariables-shortcut-1101widgets.json').read_bytes()
        before, after = json.loads(raw), json.loads(rows.mark_menu(raw, True))
        self.assertEqual(rows.mark_menu(raw, False), raw)
        self.assertEqual([rows.query(i['path']).get('kp_row') for i in after],
                         ['continue', 'upnext', 'calendar', None, 'watchlist'])
        self.assertEqual(before[3], after[3])
        for a,b in zip(before,after):
            self.assertTrue(b['path'].startswith(a['path']))
            self.assertEqual({k:v for k,v in a.items() if k!='path'},
                             {k:v for k,v in b.items() if k!='path'})
    def test_native_item_preservation_and_reordered_row(self):
        original = [card(A), card(B), card(A, e=2), card(C), card({'id':'99','title':'Movie'},'movie')]
        first = rows.decorate(row_path('watchlist'), original, self.store)
        token = rows.query(first[0][0])['kp_token']
        self.assertEqual(self.store.get(token)['shows'], [A,B,C])
        for (old,item,folder),(new,same,flag) in zip(original,first):
            self.assertIs(item,same)
            self.assertEqual(folder,flag)
            self.assertEqual(item.art,{'poster':'dummy-poster'})
            self.assertEqual(item.context_menu,['dummy-action'])
            self.assertEqual(item.resume,123)
            self.assertEqual(item.path,new)
        self.assertEqual(original[-1][0],first[-1][0])  # movie not decorated
        second = rows.decorate(row_path('watchlist'),[card(C),card(B),card(A)],self.store)
        self.assertNotEqual(rows.query(second[0][0])['kp_token'],token)
        self.assertEqual(self.store.get(token)['shows'], [A,B,C])
        self.assertEqual(self.store.get(rows.query(second[0][0])['kp_token'])['shows'], [C,B,A])
    def test_all_series_rows_create_independent_tokens(self):
        tokens = []
        for row in rows.ROW_ROUTES:
            output = rows.decorate(row_path(row), [card(A),card(B)],self.store)
            t = rows.query(output[0][0])['kp_token']
            self.assertEqual(self.store.get(t)['row'],row)
            tokens.append(t)
        self.assertEqual(len(set(tokens)),4)
    def test_browse_show_seasons_episodes_and_launch(self):
        selected = rows.decorate(row_path('watchlist'),[card(A,'tvshow'),card(B,'tvshow')],self.store)[0]
        child = rows.decorate(selected[0],[card(A,'season'),card(B,'season')],self.store)
        self.assertEqual(rows.query(child[0][0])['kp_show'],A['id'])
        self.assertNotIn('kp_token',rows.query(child[1][0]))
        final = rows.decorate(child[0][0],[card(A,e=3),card(A,e=4)],self.store)[0]
        fields = rows.query(final[0])
        intent = rows.play_intent(final[0],fields,self.store)
        self.assertEqual((intent['id'],intent['season'],intent['episode']),(A['id'],1,3))
        self.assertEqual(self.store.get(intent['token'])['row'],'watchlist')
        self.assertEqual(final[1].tag.path,final[0])
        self.assertIsNone(rows.play_intent(final[0],dict(fields,tmdb_id=B['id']),self.store))
    def test_focused_script_play_requires_exact_episode_token(self):
        chosen=rows.decorate(row_path('calendar'),[card(A,e=3),card(B)],self.store)[0]
        state={}
        class W:
            def __init__(self,_):pass
            def getProperty(self,k):return state.get(k,'')
            def setProperty(self,k,v):state[k]=v
            def clearProperty(self,k):state.pop(k,None)
        with patch.dict(sys.modules,{'xbmc':types.SimpleNamespace(getInfoLabel=lambda _:chosen[0]),
                                     'xbmcgui':types.SimpleNamespace(Window=W)}), patch.object(rows,'runtime_store',return_value=self.store):
            rows.note_focused_play({'tmdb_type':'tv','tmdb_id':A['id'],'season':1,'episode':4})
            self.assertEqual(state,{})
            rows.note_focused_play({'tmdb_type':'tv','tmdb_id':A['id'],'season':1,'episode':3})
            result=rows.read_intent(state[rows.INTENT_PROPERTY])
            self.assertEqual((result['id'],result['episode']),(A['id'],3))

    def test_current_watch_sync_proof_is_request_specific(self):
        status={}
        request='b'*32
        class W:
            def __init__(self,_):pass
            def setProperty(self,k,v):status[k]=v
        data=types.SimpleNamespace(routes={'plays':'watched'},
                                   get_sync_provider=lambda k:object(),
                                   sync=lambda *a,**k:True)
        path=rows.marked_url(url('episodes',A['id'],season=1),kp_catalog=request)
        with patch.dict(sys.modules,{'xbmcgui':types.SimpleNamespace(Window=W),
                                      'tmdbhelper.lib.addon.plugin':types.SimpleNamespace(get_setting=lambda *a:'trakt'),
                                      'tmdbhelper.lib.sync.datasync':types.SimpleNamespace(SyncDataFactory=lambda:data)}):
            self.assertTrue(rows.verify_native_catalog(path))
            self.assertEqual(status[rows.CATALOG_PROPERTY],request)
            status.clear()
            data.sync=lambda *a,**k:False
            self.assertFalse(rows.verify_native_catalog(path))
            self.assertEqual(status,{})
            self.assertTrue(rows.verify_native_catalog(row_path('upnext')))

    def test_unidentifiable_series_disables_row_capture(self):
        items = [card(A),card(B)]
        items[1][1].tag.uid = {'tvshow.tmdb': '12345'}
        self.assertEqual(rows.decorate(row_path('upnext'),items,self.store),items)
        self.assertEqual(list(pathlib.Path(self.tmp.name).glob('*.json')),[])
    def test_expired_token_and_nonrow_never_capture(self):
        store=rows.RowStore(self.tmp.name,clock=lambda:1)
        item=rows.decorate(row_path('continue'),[card(A)],store)[0]
        token=rows.query(item[0])['kp_token']
        self.assertIsNone(rows.RowStore(self.tmp.name,clock=lambda:rows.ROW_TTL+2).get(token))
        original=[card(A)]
        self.assertEqual(rows.decorate(rows.BASE+'?info=trakt_nextepisodes&tmdb_type=tv',original,store),original)
        self.assertIsNone(store.get('../secret'))
    def test_provenance_preserves_opaque_secondary_navigation_url(self):
        original=rows.BASE+'?info=episodes&tmdb_type=tv&tmdb_id=101&season=1&reload=a%20b&&plugin://another/?nested=1&tmdb_id=999'
        marked=rows.marked_url(original,kp_token='a'*32,kp_show='101')
        self.assertIn('reload=a%20b&kp_token=',marked)
        self.assertTrue(marked.endswith('&&plugin://another/?nested=1&tmdb_id=999'))
        self.assertEqual(rows.query(marked)['tmdb_id'],'101')

    def test_root_pagination_keeps_row_not_a_series(self):
        nextpath=row_path('calendar').replace('&kp_row=calendar','')+'&page=2'
        more=FakeItem(nextpath,'')
        listed=rows.decorate(row_path('calendar'),[card(A),(nextpath,more,True)],self.store)
        self.assertEqual(rows.query(listed[1][0])['kp_row'],'calendar')
        self.assertNotIn('kp_token',rows.query(listed[1][0]))


class PlannerTest(unittest.TestCase):
    def setUp(self):
        self.f=FixtureCatalog()
        self.f.add(A,[[ep(A,1,i) for i in range(1,9)],[ep(A,2,1),ep(A,2,2,air='2027-01-01')]])
        self.f.add(B,[[ep(B,1,1,1),ep(B,1,2),ep(B,1,3)]])
        self.f.add(C,[[ep(C,1,1)]])
    def choose(self,current, **kwargs):
        return plan.choose_next(SNAP,current,self.f.catalog(),**kwargs)
    def test_finish_eight_episodes_then_next_season_then_next_show(self):
        curr=target(A,1,1)
        for i in range(2,9):
            curr=self.choose(curr)
            self.assertEqual(curr,target(A,1,i))
        self.assertEqual(self.choose(curr),target(A,2,1))
        self.assertEqual(self.choose(target(A,2,1)),target(B,1,2))
        self.assertEqual(self.choose(target(B,1,2),visited={'101','102'}),target(B,1,3))
        self.assertEqual(self.choose(target(B,1,3),visited={'101','102'}),target(C,1,1))
        self.assertTrue(all(rows.query(p)['info'] in ('seasons','episodes') for p in self.f.calls))
    def test_premiered_and_native_synthetic_season(self):
        self.f.data[plan.catalog_path('seasons','101')].append({'file':url('sync_upnext','101')})
        item=self.f.data[plan.catalog_path('episodes','101',1)][1]
        item['premiered']=item.pop('firstaired')
        self.assertEqual(self.choose(target(A,1,1)),target(A,1,2))

    def test_short_tail_or_pagination_cannot_prove_caught_up(self):
        seasons=self.f.data[plan.catalog_path('seasons','101')]
        seasons[1]['episode']=3
        with self.assertRaises(plan.UnknownData): self.choose(target(A,2,1))
        seasons[1].pop('episode')
        seasons.append({'file':url('seasons','101',page=2)})
        with self.assertRaises(plan.UnknownData): self.choose(target(A,2,1))

    def test_caught_up_skips_only_proven_watched_show(self):
        self.f.add(B,[[ep(B,1,1,1)]])
        self.assertEqual(self.choose(target(A,2,1)),target(C,1,1))
    def test_watchlist_starts_earliest_unwatched_across_seasons(self):
        self.f.add(B,[[ep(B,1,1,1)],[ep(B,2,1,1),ep(B,2,2)]])
        self.assertEqual(self.choose(target(A,2,1)),target(B,2,2))
    def test_missing_trakt_auth_no_queries(self):
        self.f.authorized=False
        with self.assertRaises(plan.UnknownData): self.choose(target(A,1,8))
        self.assertEqual(self.f.calls,[])
    def test_failed_current_catalog_never_crosses_row(self):
        self.f.data[plan.catalog_path('episodes','101',2)]=[]
        with self.assertRaises(plan.UnknownData): self.choose(target(A,1,8))
        self.assertFalse(any(rows.query(p)['tmdb_id']=='102' for p in self.f.calls))
    def test_unknown_next_show_never_jumps_to_third(self):
        self.f.data[plan.catalog_path('episodes','102',1)]=[]
        with self.assertRaises(plan.UnknownData): self.choose(target(A,2,1))
        self.assertFalse(any(rows.query(p)['tmdb_id']=='103' for p in self.f.calls))
    def test_unknown_air_date_and_watchcount_fail_closed(self):
        for field in ('firstaired','playcount'):
            with self.subTest(field=field):
                items=[ep(A,1,i) for i in range(1,9)]
                items[-1].pop(field)
                self.f.add(A,[items])
                with self.assertRaises(plan.UnknownData): self.choose(target(A,1,7))
    def test_wrong_show_or_gap_fail_closed(self):
        for items in ([ep(C,1,1),ep(A,1,2)], [ep(A,1,1),ep(A,1,3)]):
            with self.subTest(items=items):
                self.f.add(A,[items])
                with self.assertRaises(plan.UnknownData): self.choose(target(A,1,1))
    def test_current_not_in_row_does_not_start_at_top(self):
        with self.assertRaises(plan.UnknownData): self.choose(target({'id':'999','title':'Other'},1,1))
        self.assertFalse(self.f.calls)
    def test_wrap_only_unvisited_shows(self):
        self.assertIsNone(self.choose(target(C,1,1),visited={'101','102','103'},wrap=True))
        self.assertEqual(self.choose(target(C,1,1),visited={'103'},wrap=True),target(A,1,1))
    def test_completed_episodes_are_not_replayed_on_stale_watch_data(self):
        self.assertEqual(self.choose(target(A,2,1),completed={('102',1,2)}),target(B,1,3))


# Minimal fixture code matches the public upstream 6.22.x anchors without
# bundling upstream implementation. Execute patched methods with dummy modules.
CONTAINER_FIXTURE = '''class Container:
    def add_items(self, items):
        if True:
            from xbmcplugin import addDirectoryItems
            addDirectoryItems(self.handle, items)
'''
ROUTER_FIXTURE = '''class Router:
    def __init__(self, paramstring):
        self.paramstring = paramstring
        self.params = {'kp_token': 'dummy', 'kp_row': 'dummy', 'kp_show': '101'}
        secondary_params = []
        self.params.update(self.configure_paths(secondary_params))
    def configure_paths(self, secondary_params):
        return {}
    def get_directory(self):
        from tmdbhelper.lib.items.routes import get_container
        return get_container()
    def play_player(self):
        from tmdbhelper.lib.script.method.play_player import play_player
        play_player(**self.params)
'''
PLAYER_FIXTURE = '''def play_player(ignore_default=False, allow_playlist=True, **kwargs):
    return kwargs
'''


class BridgeTest(unittest.TestCase):
    def setUp(self):
        self.dir=tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.root=pathlib.Path(self.dir.name)
        for rel,source in ((bridge.CONTAINER,CONTAINER_FIXTURE),(bridge.ROUTER,ROUTER_FIXTURE),
                           (bridge.PLAYER,PLAYER_FIXTURE)):
            path=self.root/rel
            path.parent.mkdir(parents=True,exist_ok=True)
            path.write_text(source)
    def test_patch_guard_and_idempotent(self):
        self.assertEqual(bridge.apply(self.root),(True,True))
        self.assertTrue(bridge.ready(self.root))
        self.assertEqual(bridge.apply(self.root),(True,False))
        self.assertEqual((self.root/bridge.HOOK).read_bytes(), (ADDON/'resources/lib/autoplay_rows.py').read_bytes())
        self.assertTrue((self.root/bridge.ROUTER).with_name('router.py.kp-for-you.bak').exists())
        ns={}
        exec((self.root/bridge.ROUTER).read_text(),ns)
        obj=ns['Router']('?kp_token=dummy')
        self.assertEqual(obj.params,{})
    def test_unsupported_shape_writes_nothing(self):
        p=self.root/bridge.ROUTER
        p.write_text(ROUTER_FIXTURE.replace('self.params.update(self.configure_paths(secondary_params))','pass'))
        self.assertEqual(bridge.apply(self.root),(False,False))
        self.assertEqual((self.root/bridge.CONTAINER).read_text(),CONTAINER_FIXTURE)
        self.assertFalse((self.root/bridge.HOOK).exists())
    def test_all_hooks_dispatch_fixture(self):
        self.assertEqual(bridge.apply(self.root),(True,True))
        called=[]
        fake_hook=types.SimpleNamespace(decorate_native=lambda p,i:[('decorated',p,i)],
                                        note_native_play=lambda p,args:called.append(('native',p,args)),
                                        note_focused_play=lambda args:called.append(('focused',args)))
        fake_player=types.SimpleNamespace(play_player=lambda **args:called.append(('play',args)))
        fake_add=types.SimpleNamespace(addDirectoryItems=lambda h,i:called.append(('items',h,i)))
        with patch.dict(sys.modules,{bridge.MODULE:fake_hook,
                'tmdbhelper.lib.script.method.play_player':fake_player,'xbmcplugin':fake_add}):
            ns={}
            exec((self.root/bridge.CONTAINER).read_text(),ns)
            c=ns['Container']();c.handle=42;c.paramstring='?kp_row=continue'
            c.add_items(['dummy'])
            exec((self.root/bridge.ROUTER).read_text(),ns)
            ns['Router']('?marker').play_player()
            exec((self.root/bridge.PLAYER).read_text(),ns)
            ns['play_player'](tmdb_id='101')
        self.assertEqual([i[0] for i in called],['items','native','play','focused'])


class Clock:
    def __init__(self):self.t=0
    def __call__(self):return self.t
    def advance(self,n):self.t+=n


class StateTest(unittest.TestCase):
    def setUp(self):
        self.clock=Clock()
        self.played=[]
        self.notices=[]
        self.props={}
        self.busy=False
        self.rpc_calls=[]
        self.abort=False
        self.fixture=FixtureCatalog()
        self.fixture.add(A,[[ep(A,1,1),ep(A,1,2)]])
        self.fixture.add(B,[[ep(B,1,1,1),ep(B,1,2)]])
        self.fixture.add(C,[[ep(C,1,1)]])
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.store=rows.RowStore(self.tmp.name)
        self.token=self.store.put('calendar',[A,B,C])
        self.props['TMDbHelper.TraktIsAuth']=str(time.time()+9999)
        owner=self
        class Player:
            def __init__(self):
                self.active=False;self.file='dummy-real-stream';self.tag=FakeTag()
            def getPlayingFile(self):return self.file
            def getVideoInfoTag(self):return self.tag
            def isPlaying(self):return self.active
        class Window:
            def __init__(self,_):pass
            def getProperty(self,k):return owner.props.get(k,'')
            def setProperty(self,k,v):owner.props[k]=v
            def clearProperty(self,k):owner.props.pop(k,None)
        class Progress:
            def __init__(self):self.canceled=False;self.closed=False
            def create(self,*a):pass
            def update(self,*a):pass
            def iscanceled(self):return self.canceled
            def close(self):self.closed=True
        class Dialog:
            def notification(self,*args):owner.notices.append(args)
            def yesno(self,*a,**k):return owner.yes
        self.yes=True
        self.settings={'autoplay_enabled':True,'autoplay_countdown':3,'autoplay_chain_limit':3,'autoplay_wrap':False}
        addon=types.SimpleNamespace(getSettingBool=lambda k:self.settings[k],
                                    getSettingInt=lambda k:self.settings[k],
                                    setSettingBool=lambda k,v:self.settings.update({k:v}))
        self.modules=patch.dict(sys.modules,{'xbmc':types.SimpleNamespace(Player=Player, executebuiltin=self.played.append,
                                         getCondVisibility=lambda k:self.busy),
                            'xbmcgui':types.SimpleNamespace(Window=Window,Dialog=Dialog,DialogProgress=Progress,NOTIFICATION_WARNING=1)})
        self.modules.start();self.addCleanup(self.modules.stop)
        sys.modules.pop('resources.lib.autoplay',None)
        self.module=importlib.import_module('resources.lib.autoplay')
        self.addCleanup(sys.modules.pop,'resources.lib.autoplay',None)
        def rpc(method,params):
            self.rpc_calls.append((method,params['directory']))
            q=rows.query(params['directory'])
            request=q.get('kp_catalog')
            if request:
                self.props[rows.CATALOG_PROPERTY]=request
            path=plan.catalog_path(q['info'],q['tmdb_id'],q.get('season'))
            data=self.fixture.read(path)
            return {'result':{'files':data,'limits':{'start':0,'end':len(data),'total':len(data)}}}
        self.engine=self.module.UpNextAutoplay(addon,lambda *args:None,rpc,
                            types.SimpleNamespace(abortRequested=lambda:self.abort),self.clock,self.store)
        self.addCleanup(self.engine.close)

    def play_event(self,show,s,e,intent=False,token=None,explicit_id=True):
        if intent:
            self.props[rows.INTENT_PROPERTY]=json.dumps({'token':token or self.token,'id':show['id'],
                                            'season':s,'episode':e,'created':time.time()})
        self.engine.player.tag=FakeTag('episode',show,s,e)
        if not explicit_id:self.engine.player.tag.uid={'tmdb':'99999'} # episode ID, NOT show ID
        self.engine.player.file='stream'
        self.engine.player.active=True
        self.engine.player.onAVStarted()
        self.engine.tick()

    def end(self):
        self.engine.player.active=False
        self.engine.player.onPlayBackEnded()
        self.engine.tick()

    def plan_next(self):
        self.clock.advance(self.module.QUIET_SECONDS)
        self.engine.tick()
        self.assertIsNotNone(self.engine.job)
        self.engine.job.thread.join(2)
        self.engine.tick()

    def finish_prompt(self):
        self.clock.advance(4)
        self.engine.tick()

    def test_each_row_from_card_to_eight_to_next_series_and_exhaustion(self):
        self.settings['autoplay_chain_limit']=20
        self.fixture.add(A,[[ep(A,1,i) for i in range(1,5)],
                            [ep(A,2,i) for i in range(1,5)]])
        for row in rows.ROW_ROUTES:
            with self.subTest(row=row):
                self.played.clear()
                media='tvshow' if row=='watchlist' else 'episode'
                path=rows.decorate(row_path(row),[card(A,media),card(B,media),card(C,media)],self.store)[0][0]
                if media=='tvshow':
                    path=rows.decorate(path,[card(A,'season')],self.store)[0][0]
                    path=rows.decorate(path,[card(A)],self.store)[0][0]
                self.props[rows.INTENT_PROPERTY]=json.dumps(rows.play_intent(path,rows.query(path),self.store))
                self.play_event(A,1,1)
                frozen=self.engine.token
                self.store.put(row,[C,A,B])
                for show,s,e in ([(A,1,i) for i in range(2,5)]+[(A,2,i) for i in range(1,5)]
                                 +[(B,1,2),(C,1,1)]):
                    self.end()
                    self.plan_next()
                    self.finish_prompt()
                    self.assertEqual(self.engine.expected,target(show,s,e))
                    self.assertIn(frozen,self.played[-1])
                    self.play_event(show,s,e,explicit_id=False)
                self.end()
                self.plan_next()
                self.assertIsNone(self.engine.snapshot)
                self.assertEqual(len(self.played),9)

    def test_idle_and_unmarked_never_list_upnext(self):
        self.clock.advance(1000);self.engine.tick()
        self.play_event(A,1,1,intent=False)
        self.end();self.clock.advance(1000);self.engine.tick()
        self.assertFalse(self.rpc_calls);self.assertFalse(self.played)

    def test_runplugin_exact_target_and_native_handoff_persists_order(self):
        self.play_event(A,1,1,intent=True,explicit_id=False)
        self.assertEqual(self.engine.snapshot['shows'],[A,B,C])
        reordered=self.store.put('calendar',[C,B,A])
        self.end()
        # Red Light moves to the next episode without service launching.
        self.clock.advance(1);self.play_event(A,1,2,explicit_id=False)
        self.assertEqual(self.engine.token,self.token)
        self.assertEqual(self.engine.chain,1)
        self.assertFalse(self.played)
        self.end();self.plan_next();self.finish_prompt()
        self.assertEqual(len(self.played),1)
        self.assertTrue(self.played[0].startswith('RunPlugin('))
        self.assertIn('tmdb_id=102',self.played[0]);self.assertIn('episode=2',self.played[0])
        self.assertNotIn(reordered,self.played[0])
        self.assertEqual(self.engine.expected,target(B,1,2))
        self.play_event(B,1,2,True,explicit_id=False)
        self.assertEqual(self.engine.current,target(B,1,2))
        self.assertEqual(self.engine.snapshot['shows'],[A,B,C])
        self.assertEqual(self.engine.chain,2)
        self.assertIsNone(self.engine.expected)

    def test_dummy_clip_stop_does_not_consume_intent_or_reset(self):
        self.props[rows.INTENT_PROPERTY]=json.dumps({'token':self.token,'id':A['id'],'season':1,'episode':1,'created':time.time()})
        p=self.engine.player
        p.file='/foo/plugin.video.themoviedb.helper/resources/dummy.mp4'
        p.active=True;p.onAVStarted();p.active=False;p.onPlayBackStopped()
        self.engine.tick()
        self.assertIn(rows.INTENT_PROPERTY,self.props)
        self.play_event(A,1,1,explicit_id=False)
        self.assertEqual(self.engine.current,target(A,1,1))
        self.end();self.plan_next();self.finish_prompt()
        p.file='/foo/plugin.video.themoviedb.helper/resources/dummy.mp4'
        p.onAVStarted();p.onPlayBackStopped();self.engine.tick()
        self.assertEqual(self.engine.expected,target(A,1,2))
        self.play_event(A,1,2)
        self.assertEqual(self.engine.current,target(A,1,2))

    def test_unrelated_manual_start_clears_chain(self):
        self.play_event(A,1,1,True)
        self.end();self.play_event(C,1,1)
        self.assertIsNone(self.engine.snapshot)
        self.end();self.clock.advance(30);self.engine.tick()
        self.assertFalse(self.played)
    def test_explicit_new_row_overrides_old_even_same_show(self):
        self.play_event(A,1,1,True)
        token=self.store.put('watchlist',[A,C,B])
        self.end();self.play_event(A,1,2,True,token=token)
        self.assertEqual(self.engine.snapshot['row'],'watchlist')
        self.assertEqual(self.engine.snapshot['shows'],[A,C,B])
    def test_movie_does_not_inherit_row(self):
        self.play_event(A,1,1,True)
        self.end();p=self.engine.player;p.tag=FakeTag('movie')
        p.active=True;p.onAVStarted();self.engine.tick()
        self.clock.advance(6);self.engine.tick()
        self.assertIsNone(self.engine.snapshot)
        self.assertFalse(self.played)
    def test_stop_and_countdown_cancel(self):
        self.play_event(A,1,1,True);self.end();self.plan_next()
        self.engine.prompt['dialog'].canceled=True
        self.engine.tick();self.finish_prompt()
        self.assertFalse(self.played)
        self.play_event(A,1,1,True);self.engine.player.onPlayBackStopped();self.engine.tick()
        self.clock.advance(60);self.engine.tick()
        self.assertFalse(self.played)
    def test_scraper_cancel_during_plan(self):
        self.play_event(A,1,1,True)
        self.end()
        self.clock.advance(8)
        self.engine.tick()
        self.engine.job.thread.join(2)
        self.busy=True
        self.engine.tick()
        self.busy=False
        self.engine.tick()
        self.clock.advance(16)
        self.engine.tick()
        self.assertIsNone(self.engine.snapshot)
        self.assertFalse(self.played)

    def test_late_still_watching_approval(self):
        self.play_event(A,1,1,True)
        self.engine.chain=3
        self.end()
        self.plan_next()
        self.clock.advance(61)
        self.engine.tick()
        self.assertFalse(self.played)
        self.assertIsNone(self.engine.snapshot)

    def test_scraper_cancel_does_not_launch(self):
        self.play_event(A,1,1,True);self.end()
        self.busy=True;self.clock.advance(9);self.engine.tick()
        self.busy=False;self.engine.tick();self.clock.advance(16);self.engine.tick()
        self.assertIsNone(self.engine.snapshot);self.assertFalse(self.played)
    def test_delayed_native_handoff_after_dialog(self):
        self.play_event(A,1,1,True);self.end()
        self.busy=True;self.clock.advance(9);self.engine.tick()
        self.busy=False;self.engine.tick();self.clock.advance(3)
        self.play_event(A,1,2)
        self.assertEqual(self.engine.current,target(A,1,2));self.assertEqual(self.engine.token,self.token)
    def test_401_and_listing_error_do_not_launch(self):
        self.play_event(A,1,1,True);self.end()
        self.props['TMDbHelper.TraktRefreshAttempts']='1'
        self.plan_next();self.assertFalse(self.rpc_calls);self.assertFalse(self.played)
        self.props['TMDbHelper.TraktRefreshAttempts']='0'
        self.play_event(A,1,1,True);self.end()
        self.engine.jsonrpc=lambda *a:{'error':{'code':-32100,'message':'401'}}
        self.plan_next();self.assertIsNone(self.engine.snapshot);self.assertFalse(self.played)
    def test_cached_catalog_without_current_sync_proof_stops(self):
        self.play_event(A,1,2,True);self.end()
        def stale(method,params):
            q=rows.query(params['directory'])
            data=self.fixture.read(plan.catalog_path(q['info'],q['tmdb_id'],q.get('season')))
            # The provider might still return cached items after a 401.
            return {'result':{'files':data,'limits':{'start':0,'end':len(data),'total':len(data)}}}
        self.engine.jsonrpc=stale
        self.plan_next()
        self.assertIsNone(self.engine.snapshot);self.assertFalse(self.played)

    def test_partial_listing_not_caught_up(self):
        self.play_event(A,1,2,True);self.end()
        self.engine.jsonrpc=lambda *a:{'result':{'files':manifest(A,1),'limits':{'start':0,'end':1,'total':9}}}
        self.plan_next();self.assertFalse(self.played);self.assertIsNone(self.engine.snapshot)
    def test_stalled_lookup_cancels_nonblocking_and_late_result_ignored(self):
        self.play_event(A,1,1,True);self.end()
        release=threading.Event()
        original=self.engine.jsonrpc
        def blocked(*a):
            release.wait(2)
            return original(*a)
        self.engine.jsonrpc=blocked
        self.clock.advance(8)
        start=time.monotonic();self.engine.tick()
        self.assertLess(time.monotonic()-start,.3)
        self.clock.advance(self.module.PLAN_TIMEOUT+1);self.engine.tick()
        self.assertIsNone(self.engine.snapshot);self.assertFalse(self.played)
        release.set();self.engine.job.thread.join(2);self.engine.tick()
        self.assertFalse(self.played)
    def test_watchdog_and_wrong_started_episode_not_our_play(self):
        self.play_event(A,1,1,True);self.end();self.plan_next();self.finish_prompt()
        self.clock.advance(self.module.START_WATCHDOG_SECONDS+1);self.engine.tick()
        self.assertFalse(self.settings['autoplay_enabled']);self.assertTrue(self.notices)
        self.assertEqual(len(self.played),1)
    def test_wrong_playback_after_dispatch_never_reuses_previous_row(self):
        self.play_event(A,1,1,True);self.end();self.plan_next();self.finish_prompt()
        self.assertEqual(self.engine.expected,target(A,1,2))
        self.play_event(C,1,1)
        self.assertIsNone(self.engine.snapshot);self.assertIsNone(self.engine.expected)
        self.end();self.clock.advance(100);self.engine.tick()
        self.assertEqual(len(self.played),1)

    def test_stop_during_inflight_catalog(self):
        self.play_event(A,1,1,True);self.end()
        release=threading.Event()
        def blocked(*args):
            release.wait(2)
            return {'error': {'code': -1}}
        self.engine.jsonrpc=blocked
        self.clock.advance(8);self.engine.tick()
        self.engine.player.onPlayBackStopped();self.engine.tick()
        release.set();self.engine.job.thread.join(2);self.engine.tick()
        self.assertIsNone(self.engine.snapshot);self.assertFalse(self.played)

    def test_still_watching_denial(self):
        self.settings['autoplay_chain_limit']=1
        self.play_event(A,1,1,True);self.end();self.play_event(A,1,2)
        self.yes=False;self.end();self.plan_next()
        for _ in range(50):
            if not self.engine.prompt or self.engine.prompt.get('done'):break
            time.sleep(.01)
        self.engine.tick()
        self.assertIsNone(self.engine.snapshot);self.assertFalse(self.played)

if __name__=='__main__':
    unittest.main(verbosity=2)
