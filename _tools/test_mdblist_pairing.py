"""Dummy-only TLS integration and Kodi API contract tests.

Run from repo root: python3 -m unittest discover -s _tools -p test_mdblist_pairing.py
Endpoints are socketpairs and an optional isolated loopback socket; no requests
to MDBList or real Kodi settings.
"""
import importlib
import json
import pathlib
import socket
import ssl
import struct
import sys
import tempfile
import threading
import time
import types
import unittest
from unittest import mock
from xml.etree import ElementTree as ET

ROOT = pathlib.Path(__file__).resolve().parents[1]
ADDON = ROOT / "src" / "service.kodipersonal.setup"
sys.path.insert(0, str(ADDON))
from resources.lib import mdblist_pairing as p

DUMMY = "TEST_ONLY_NOT_A_REAL_CREDENTIAL"
PIN = "01234567"


class Listener:
    """Only the accept/bind layer is replaced; TLS runs on real OS sockets."""
    def __init__(self, *sockets):
        self.sockets = list(sockets)
        self.closed = False

    def accept(self):
        assert not self.closed
        return self.sockets.pop(0), ("192.168.1.25", 57001)

    def close(self):
        self.closed = True
        for sock in self.sockets:
            sock.close()
        self.sockets.clear()

    def fileno(self):
        return -1 if self.closed else 1


class PairingTests(unittest.TestCase):
    def setUp(self):
        self.reads = []
        self.saved = []
        self.approvals = []
        self.errors = []
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.ctx, self.code = p.server_context(self.temp.name)
        self.assertEqual(list(pathlib.Path(self.temp.name).iterdir()), [])
        self.guard = p.Guard(time.monotonic() + 8)

    def start(self, sockets, approve=True, key=DUMMY, guard=None, custom_approve=None):
        listener = Listener(*sockets)
        def read_key():
            self.reads.append(True)
            return key
        def approval(peer, g):
            self.assertEqual(peer, "192.168.1.25")
            self.approvals.append(True)
            return custom_approve(peer, g) if custom_approve else approve
        def worker():
            try:
                p.serve(listener, self.ctx, PIN, guard or self.guard, approval, read_key)
            except Exception as exc:
                self.errors.append(type(exc))
        thread = threading.Thread(target=worker, daemon=True)
        thread.start()
        return listener, thread

    def finish(self, listener, thread):
        thread.join(10)
        self.assertFalse(thread.is_alive(), "sender did not terminate")
        self.assertTrue(listener.closed)

    def client(self, raw, pin=PIN, verify=None, store=None, guard=None, waiting=lambda: None):
        return p.receive(raw, pin, guard or self.guard,
                         verify or (lambda code, g: code == self.code),
                         store or self.saved.append, waiting)

    def test_success_native_tls_two_approvals(self):
        a, b = socket.socketpair()
        listener, thread = self.start([a])
        def store(key):
            self.assertEqual(self.approvals, [True])
            self.assertEqual(self.reads, [True])
            self.saved.append(key)
        self.assertTrue(self.client(b, store=store))
        self.finish(listener, thread)
        self.assertFalse(self.errors)
        self.assertEqual(self.saved, [DUMMY])

    def test_different_certs(self):
        _, code = p.server_context(self.temp.name)
        self.assertNotEqual(code, self.code)
        self.assertRegex(code, r"^[A-F0-9]{4}(-[A-F0-9]{4}){4}$")

    def test_fingerprint_mismatch_never_requests(self):
        a, b = socket.socketpair()
        # Additional failed attempts are immediately closed to exercise limit.
        extras = [socket.socketpair() for _ in range(2)]
        for _, client in extras:
            client.close()
        listener, thread = self.start([a] + [s for s, _ in extras])
        with self.assertRaises(p.Cancelled):
            self.client(b, verify=lambda code, g: code != self.code)
        self.finish(listener, thread)
        self.assertFalse(self.approvals)
        self.assertFalse(self.reads)
        self.assertFalse(self.saved)

    def test_wrong_pin_three_attempts(self):
        pairs = [socket.socketpair() for _ in range(3)]
        listener, thread = self.start([server for server, _ in pairs])
        for _, client in pairs:
            with self.assertRaises(p.Denied):
                self.client(client, pin="99999999")
        self.finish(listener, thread)
        self.assertEqual(self.errors, [p.PairingError])
        self.assertFalse(self.reads)
        self.assertFalse(self.approvals)

    def test_sender_denial_consumes_session(self):
        a, b = socket.socketpair()
        listener, thread = self.start([a], approve=False)
        with self.assertRaises(p.Denied):
            self.client(b)
        self.finish(listener, thread)
        self.assertEqual(self.errors, [p.Denied])
        self.assertFalse(self.saved)
        self.assertFalse(self.reads)

    def test_receiver_cancel_before_ready(self):
        a, b = socket.socketpair()
        cancelled = threading.Event()
        def approve(peer, g):
            cancelled.set()
            # Ensure recipient cancels while waiting, even after sender agrees.
            time.sleep(0.3)
            return True
        listener, thread = self.start([a], custom_approve=approve)
        with self.assertRaises(p.Cancelled):
            self.client(b, guard=p.Guard(time.monotonic() + 8, cancelled.is_set))
        self.finish(listener, thread)
        self.assertFalse(self.reads)
        self.assertFalse(self.saved)

    def test_sender_expiry_while_approving(self):
        a, b = socket.socketpair()
        def approve(peer, g):
            time.sleep(0.4)
            return True
        listener, thread = self.start([a], guard=p.Guard(time.monotonic() + .3),
                                      custom_approve=approve)
        with self.assertRaises((p.InvalidRequest, OSError)):
            self.client(b)
        self.finish(listener, thread)
        self.assertEqual(self.errors, [p.Expired])
        self.assertFalse(self.reads)
        self.assertFalse(self.saved)

    def test_existing_key_race_during_transfer(self):
        a, b = socket.socketpair()
        listener, thread = self.start([a])
        def store(key):
            raise p.ExistingKey()
        with self.assertRaises(p.ExistingKey):
            self.client(b, store=store)
        self.finish(listener, thread)
        self.assertEqual(self.errors, [p.Unconfirmed])
        self.assertFalse(self.saved)

    def test_missing_source_key(self):
        a, b = socket.socketpair()
        listener, thread = self.start([a], key="")
        with self.assertRaises((p.InvalidRequest, OSError)):
            self.client(b)
        self.finish(listener, thread)
        self.assertEqual(self.errors, [p.PairingError])
        self.assertFalse(self.saved)

    def test_expired_guard_before_io(self):
        with self.assertRaises(p.Expired):
            p.Guard(time.monotonic() - 1).check()

    def test_cancelled_guard_before_io(self):
        with self.assertRaises(p.Cancelled):
            p.Guard(time.monotonic() + 1, lambda: True).check()

    def test_explicit_tls_version_and_encryption(self):
        a, b = socket.socketpair()
        result = []
        def server():
            with a, p.tls_wrap(self.ctx, a, self.guard, server=True) as connection:
                result.append(connection.version())
                self.assertNotEqual(connection.cipher()[0], "NULL")
                self.assertEqual(p.recv_frame(connection, self.guard),
                                 {"v": p.VERSION, "kind": "dummy"})
        thread = threading.Thread(target=server, daemon=True)
        thread.start()
        with b, p.tls_wrap(p._tls_context(False), b, self.guard) as connection:
            self.assertEqual(p.fingerprint(connection.getpeercert(binary_form=True)), self.code)
            self.assertIn(connection.version(), ("TLSv1.2", "TLSv1.3"))
            p.send_frame(connection, self.guard, kind="dummy")
        thread.join(5)
        self.assertFalse(thread.is_alive())
        self.assertIn(result[0], ("TLSv1.2", "TLSv1.3"))
        self.assertEqual(self.ctx.minimum_version, ssl.TLSVersion.TLSv1_2)

    def test_actual_tcp_loopback_if_available(self):
        # Production rejects loopback; override the address check only here to
        # exercise real accept/connect TCP on an ephemeral test-only port.
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
                probe.bind(("127.0.0.1", 0))
                port = probe.getsockname()[1]
        except OSError:
            self.skipTest("host sandbox does not permit loopback bind")
        with mock.patch.object(p, "PORT", port), mock.patch.object(p, "private_address", lambda x: x):
            listener = p.open_listener("127.0.0.1")
            guard = p.Guard(time.monotonic() + 5)
            errors = []
            def serve():
                try:
                    p.serve(listener, self.ctx, PIN, guard, lambda peer, g: True, lambda: DUMMY)
                except Exception as exc:
                    errors.append(type(exc))
            thread = threading.Thread(target=serve, daemon=True)
            thread.start()
            try:
                self.assertTrue(self.client(p.connect("127.0.0.1", guard), guard=guard))
            finally:
                thread.join(6)
                listener.close()
            self.assertFalse(thread.is_alive())
            self.assertFalse(errors)
            self.assertEqual(self.saved, [DUMMY])

    def test_wrong_pin_then_correct_and_listener_consumed(self):
        first_a, first_b = socket.socketpair()
        second_a, second_b = socket.socketpair()
        third_a, third_b = socket.socketpair()
        listener, thread = self.start([first_a, second_a, third_a])
        with third_b:
            with self.assertRaises(p.Denied):
                self.client(first_b, pin="11111111")
            self.assertTrue(self.client(second_b))
            self.finish(listener, thread)
            self.assertEqual(third_b.recv(1), b"")
        self.assertEqual(self.reads, [True])
        self.assertEqual(self.approvals, [True])
        self.assertEqual(self.saved, [DUMMY])

    def test_cancel_before_accept_closes_listener(self):
        listener = Listener()
        with self.assertRaises(p.Cancelled):
            p.serve(listener, self.ctx, PIN, p.Guard(time.monotonic() + 5, lambda: True),
                    lambda peer, g: self.fail("unexpected approval"),
                    lambda: self.fail("unexpected key read"))
        self.assertTrue(listener.closed)

    def test_oversized_frame(self):
        a, b = socket.socketpair()
        with a, b:
            a.setblocking(False)
            b.sendall(struct.pack("!I", p.MAX_FRAME + 1))
            with self.assertRaises(p.InvalidRequest):
                p.recv_frame(a, self.guard)

    def test_malformed_json(self):
        a, b = socket.socketpair()
        with a, b:
            a.setblocking(False)
            b.sendall(struct.pack("!I", 5) + b"oops!")
            with self.assertRaises(p.InvalidRequest):
                p.recv_frame(a, self.guard)

    def test_private_addresses_only(self):
        for addr in ("192.168.1.2", "10.1.2.3", "172.16.2.3", "172.31.2.3"):
            self.assertEqual(p.private_address(addr), addr)
        for addr in ("localhost", "127.0.0.1", "0.0.0.0", "8.8.8.8",
                     "172.32.1.1", "::1", "169.254.1.1", "192.168.1.2:99"):
            with self.assertRaises(p.PairingError):
                p.private_address(addr)

    def test_pin_and_key_validation(self):
        self.assertTrue(p.valid_pin(PIN))
        self.assertTrue(p.valid_pin(p.new_pin()))
        for bad in ("", "1234567", "123456789", "００００００００", "1234-567"):
            self.assertFalse(p.valid_pin(bad))
        for bad in ("", "x\nx", "a b", "a" * 513, None):
            self.assertFalse(p.valid_key(bad))


class KodiContractTests(unittest.TestCase):
    def setUp(self):
        self.settings = {"apikey": "", "unrelated": "leave-this-alone"}
        self.writes = []
        settings, writes = self.settings, self.writes
        class FakeAddon:
            def getSettingString(self, key):
                return settings[key]
            def setSettingString(self, key, value):
                writes.append(key)
                settings[key] = value
                return True
        def addon(addon_id):
            self.assertEqual(addon_id, "script.module.tmdbhelper.sync.mdblist")
            return FakeAddon()
        self.modules = mock.patch.dict(sys.modules, {
            "xbmc": types.ModuleType("xbmc"),
            "xbmcaddon": types.SimpleNamespace(Addon=addon),
            "xbmcgui": types.ModuleType("xbmcgui"),
            "xbmcvfs": types.ModuleType("xbmcvfs"),
        })
        self.modules.start()
        self.addCleanup(self.modules.stop)
        sys.modules.pop("pair_mdblist", None)
        self.module = importlib.import_module("pair_mdblist")
        self.addCleanup(sys.modules.pop, "pair_mdblist", None)

    def test_only_provider_key_written(self):
        self.module.Provider().save_if_empty(DUMMY)
        self.assertEqual(self.writes, ["apikey"])
        self.assertEqual(self.settings, {"apikey": DUMMY, "unrelated": "leave-this-alone"})

    def test_never_overwrite_existing_key(self):
        self.settings["apikey"] = "DUMMY_EXISTING_VALUE"
        with self.assertRaises(p.ExistingKey):
            self.module.Provider().save_if_empty(DUMMY)
        self.assertEqual(self.writes, [])
        self.assertEqual(self.settings["apikey"], "DUMMY_EXISTING_VALUE")

    def test_shipped_defaults_never_clear_key(self):
        cfg = json.loads((ADDON / "resources/config/mdblist_settings.json").read_text())
        self.assertEqual(cfg["target_addon"], self.module.PROVIDER)
        self.assertEqual(cfg["settings"], {})

    def test_actions_are_opt_in(self):
        root = ET.parse(ADDON / "resources/settings.xml").getroot()
        actions = root.findall(".//category[@id='mdblist_pairing']//setting")
        self.assertEqual(len(actions), 2)
        for action, name in zip(actions, ("send", "receive")):
            self.assertEqual(action.attrib["type"], "action")
            self.assertEqual(action.findtext("data"), "RunScript($CWD/pair_mdblist.py," + name + ")")
            self.assertEqual(action.findtext("control/close"), "true")
        self.assertNotIn("mdblist_pairing", (ADDON / "service.py").read_text())

    def test_both_streaming_chart_widgets_kept(self):
        combined = "\n".join(x.read_text() for x in (ADDON / "resources/menu").glob("*.json"))
        self.assertIn("mdblist_streamingchart", combined)
        # Both movie and TV entries, from original widgets.
        files = list((ADDON / "resources/menu").glob("*.json"))
        charts = [line for f in files for line in f.read_text().splitlines()
                  if "mdblist_streamingchart" in line]
        self.assertTrue(any("tmdb_type=movie" in line for line in charts))
        self.assertTrue(any("tmdb_type=tv" in line for line in charts))


if __name__ == "__main__":
    unittest.main(verbosity=2)
