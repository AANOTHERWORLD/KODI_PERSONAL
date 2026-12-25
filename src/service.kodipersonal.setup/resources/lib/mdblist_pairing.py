"""One-shot MDBList pairing. No Kodi imports, network at import, or logging.

TLS authenticates the sender by an out-of-band certificate fingerprint and
encrypts all protocol messages. The sender authenticates the recipient with
a one-time PIN and an explicit, separate local approval.
"""
import datetime
import errno
import hashlib
import hmac
import ipaddress
import json
import os
import secrets
import select
import socket
import ssl
import struct
import sys
import tempfile
import time

PORT = 49321
TTL = 180
ATTEMPT_TTL = 75
MAX_ATTEMPTS = 3
PIN_LENGTH = 8
MAX_FRAME = 4096
VERSION = 1
PRIVATE_NETS = tuple(ipaddress.IPv4Network(n) for n in
                     ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))


class PairingError(Exception):
    """Only fixed messages; never include data supplied by a peer."""


class Cancelled(PairingError):
    pass


class Expired(PairingError):
    pass


class Denied(PairingError):
    pass


class ExistingKey(PairingError):
    pass


class Unconfirmed(PairingError):
    """Transfer may have completed, but receiver did not acknowledge it."""


class InvalidRequest(PairingError):
    pass


class Guard:
    def __init__(self, deadline, cancelled=lambda: False):
        self.deadline = deadline
        self.cancelled = cancelled

    def check(self):
        if self.cancelled():
            raise Cancelled()
        if time.monotonic() >= self.deadline:
            raise Expired()

    def seconds(self):
        self.check()
        return max(0, self.deadline - time.monotonic())

    def attempt(self):
        return Guard(min(self.deadline, time.monotonic() + ATTEMPT_TTL),
                     self.cancelled)


def private_address(value):
    try:
        ip = ipaddress.IPv4Address(value)
    except (ValueError, TypeError):
        raise PairingError("Use a private IPv4 address on the local network.") from None
    if not any(ip in net for net in PRIVATE_NETS):
        raise PairingError("Use a private IPv4 address on the local network.")
    return str(ip)


def new_pin():
    return str(secrets.randbelow(10 ** PIN_LENGTH)).zfill(PIN_LENGTH)


def valid_pin(value):
    return (isinstance(value, str) and len(value) == PIN_LENGTH
            and value.isascii() and value.isdigit())


def valid_key(value):
    # Provider tokens are printable, non-whitespace ASCII. Bound both sides.
    return (isinstance(value, str) and 1 <= len(value) <= 512
            and all(33 <= ord(c) <= 126 for c in value))


def fingerprint(der):
    # 80 bits of the SHA-256 certificate digest, compared out of band in full.
    digest = hashlib.sha256(der).hexdigest()[:20].upper()
    return "-".join(digest[i:i + 4] for i in range(0, 20, 4))


def _tls_context(server):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER if server else ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    if not server:
        # No CA or hostname trust: the receiver MUST explicitly verify the
        # ephemeral cert fingerprint before transmitting any protocol data.
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    if hasattr(ssl, "OP_NO_RENEGOTIATION"):
        ctx.options |= ssl.OP_NO_RENEGOTIATION
    if hasattr(ssl, "OP_NO_TICKET"):
        ctx.options |= ssl.OP_NO_TICKET
    return ctx


def server_context(temp_root=None):
    """Generate a fresh, self-signed P-256 cert; native TLS handles all traffic.

    Vendored, pinned pure-Python libraries create the single short-lived X.509
    identity. No installed OpenSSL executable or Android-specific wheel needed.
    SSLContext retains the identity; private temp files are removed immediately.
    """
    path = os.path.join(os.path.dirname(__file__), "vendor")
    sys.path.insert(0, path)
    try:
        import ecdsa
        from asn1crypto import keys, x509
        signing_key = ecdsa.SigningKey.generate(curve=ecdsa.NIST256p,
                                                 hashfunc=hashlib.sha256)
        name = x509.Name.build({"common_name": "Kodi MDBList One-Time Pairing"})
        now = datetime.datetime.now(datetime.timezone.utc)
        tbs = x509.TbsCertificate({
            "version": "v3",
            "serial_number": secrets.randbits(159) or 1,
            "signature": {"algorithm": "sha256_ecdsa"},
            "issuer": name,
            "validity": {
                "not_before": x509.Time({"utc_time": now - datetime.timedelta(minutes=5)}),
                "not_after": x509.Time({"utc_time": now + datetime.timedelta(minutes=10)}),
            },
            "subject": name,
            "subject_public_key_info": keys.PublicKeyInfo.load(signing_key.verifying_key.to_der()),
            "extensions": [
                {"extn_id": "basic_constraints", "critical": True,
                 "extn_value": {"ca": False}},
                {"extn_id": "key_usage", "critical": True,
                 "extn_value": {"digital_signature"}},
                {"extn_id": "extended_key_usage", "critical": False,
                 "extn_value": ["server_auth"]},
            ],
        })
        signature = signing_key.sign_deterministic(tbs.dump(), hashfunc=hashlib.sha256,
                                                     sigencode=ecdsa.util.sigencode_der)
        der = x509.Certificate({"tbs_certificate": tbs,
                                "signature_algorithm": {"algorithm": "sha256_ecdsa"},
                                "signature_value": signature}).dump()
        context = _tls_context(True)
        with tempfile.TemporaryDirectory(prefix="mdblist-pair-", dir=temp_root) as root:
            cert_path, key_path = (os.path.join(root, f) for f in ("cert.pem", "key.pem"))
            for filename, data in ((cert_path, ssl.DER_cert_to_PEM_cert(der).encode("ascii")),
                                   (key_path, signing_key.to_pem(format="pkcs8"))):
                with os.fdopen(os.open(filename, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600),
                               "wb") as output:
                    output.write(data)
            context.load_cert_chain(cert_path, key_path)
        return context, fingerprint(der)
    finally:
        sys.path.remove(path)


def _wait(sock, guard, write=False):
    guard.check()
    select.select([] if write else [sock], [sock] if write else [], [],
                  min(0.2, guard.seconds()))
    guard.check()


def _io(sock, guard, operation):
    while True:
        guard.check()
        try:
            result = operation()
            guard.check()
            return result
        except ssl.SSLWantReadError:
            _wait(sock, guard)
        except ssl.SSLWantWriteError:
            _wait(sock, guard, write=True)
        except BlockingIOError:
            _wait(sock, guard)


def tls_wrap(context, raw, guard, server=False):
    raw.setblocking(False)
    # Fail before SSL takes ownership if the peer has already disconnected.
    raw.getpeername()
    wrapped = context.wrap_socket(raw, server_side=server,
                                  do_handshake_on_connect=False)
    try:
        _io(wrapped, guard, wrapped.do_handshake)
        return wrapped
    except BaseException:
        wrapped.close()
        raise


def _read_exact(sock, count, guard):
    data = bytearray()
    while len(data) < count:
        chunk = _io(sock, guard, lambda: sock.recv(count - len(data)))
        if not chunk:
            raise InvalidRequest()
        data.extend(chunk)
    return bytes(data)


def recv_frame(sock, guard):
    size = struct.unpack("!I", _read_exact(sock, 4, guard))[0]
    if not 1 <= size <= MAX_FRAME:
        raise InvalidRequest()
    try:
        frame = json.loads(_read_exact(sock, size, guard).decode("utf-8"))
    except (ValueError, UnicodeError, RecursionError):
        raise InvalidRequest() from None
    if not isinstance(frame, dict) or type(frame.get("v")) is not int or frame["v"] != VERSION:
        raise InvalidRequest()
    return frame


def send_frame(sock, guard, **message):
    frame = json.dumps(dict(v=VERSION, **message), separators=(",", ":")).encode("utf-8")
    if not 1 <= len(frame) <= MAX_FRAME:
        raise InvalidRequest()
    data = memoryview(struct.pack("!I", len(frame)) + frame)
    while data:
        size = _io(sock, guard, lambda: sock.send(data))
        if not size:
            raise InvalidRequest()
        data = data[size:]


def expect(sock, guard, kind, *fields):
    frame = recv_frame(sock, guard)
    if frame == {"v": VERSION, "kind": "denied"}:
        raise Denied()
    if frame.get("kind") != kind or set(frame) != {"v", "kind", *fields}:
        raise InvalidRequest()
    return frame


def open_listener(address):
    host = private_address(address)
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        listener.bind((host, PORT))
        listener.listen(1)
        listener.setblocking(False)
        return listener
    except BaseException:
        listener.close()
        raise


def _accept(listener, guard):
    while True:
        guard.check()
        try:
            raw, peer = listener.accept()
        except BlockingIOError:
            _wait(listener, guard)
            continue
        return raw, peer[0]


def serve(listener, context, pin, guard, approve, read_key):
    """Accept at most one valid request. Close listener on authorization attempt.

    approve(peer, guard) requires local interaction. read_key is never called
    until the sender approved AND the recipient confirmed it remains ready.
    """
    try:
        for _ in range(MAX_ATTEMPTS):
            raw, peer = _accept(listener, guard)
            with raw:
                try:
                    private_address(peer)
                except PairingError:
                    continue
                try:
                    attempt = guard.attempt()
                    with tls_wrap(context, raw, attempt, server=True) as conn:
                        request = expect(conn, attempt, "pair", "pin")
                        if not valid_pin(request["pin"]) or not hmac.compare_digest(pin, request["pin"]):
                            send_frame(conn, attempt, kind="denied")
                            continue
                        # Consume this PIN even if approval is denied/aborted.
                        listener.close()
                        guard.check()
                        if not approve(peer, guard):
                            send_frame(conn, guard, kind="denied")
                            raise Denied()
                        guard.check()
                        send_frame(conn, guard, kind="approved")
                        expect(conn, guard, "ready")
                        guard.check()
                        key = read_key()
                        if not valid_key(key):
                            raise PairingError("The sender has no usable MDBList API key.")
                        guard.check()
                        try:
                            send_frame(conn, guard, kind="key", key=key)
                            expect(conn, guard, "saved")
                        except (PairingError, OSError):
                            raise Unconfirmed() from None
                        return
                except (Cancelled, Denied, Unconfirmed):
                    raise
                except (Expired, InvalidRequest, OSError):
                    if listener.fileno() < 0:
                        raise
                    guard.check()
                    continue
        raise PairingError("Too many unsuccessful pairing attempts. Start a new session.")
    finally:
        listener.close()


def receive(raw, pin, guard, verify, store_key, waiting=lambda: None):
    """Pinned TLS only; verify(code, guard) must be a local affirmative action.

    store_key performs the final blank-setting check and returns only after
    persistence was verified. No credentials are returned to caller.
    """
    with raw:
        with tls_wrap(_tls_context(False), raw, guard) as conn:
            der = conn.getpeercert(binary_form=True)
            if not der or not verify(fingerprint(der), guard):
                raise Cancelled()
            guard.check()
            waiting()
            send_frame(conn, guard, kind="pair", pin=pin)
            expect(conn, guard, "approved")
            guard.check()
            send_frame(conn, guard, kind="ready")
            frame = expect(conn, guard, "key", "key")
            if not valid_key(frame["key"]):
                raise InvalidRequest()
            guard.check()
            store_key(frame["key"])
            # Don't pretend a failed acknowledgement means no local write.
            try:
                send_frame(conn, guard, kind="saved")
            except (OSError, PairingError):
                return False
            return True


def connect(address, guard):
    host = private_address(address)
    raw = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        raw.setblocking(False)
        result = raw.connect_ex((host, PORT))
        if result != 0:
            pending = {errno.EINPROGRESS, errno.EWOULDBLOCK, errno.EALREADY, errno.EINTR}
            pending.add(getattr(errno, "WSAEWOULDBLOCK", errno.EWOULDBLOCK))
            if result not in pending:
                raise PairingError("Could not connect to the sender.")
            while not select.select([], [raw], [], 0)[1]:
                _wait(raw, guard, write=True)
            if raw.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR):
                raise PairingError("Could not connect to the sender.")
        guard.check()
        return raw
    except BaseException:
        raw.close()
        raise
