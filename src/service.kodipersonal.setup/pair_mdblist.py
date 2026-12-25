"""Kodi settings actions for explicit MDBList pairing; never a background task."""
import socket
import sys
import time

import xbmc
import xbmcaddon
import xbmcgui
import xbmcvfs

from resources.lib import mdblist_pairing as pairing

PROVIDER = "script.module.tmdbhelper.sync.mdblist"
SETTING = "apikey"
TITLE = "MDBList private pairing"
LOCK_PORT = 49322  # A local, non-listening lock for concurrent UI actions.


class Provider:
    """Only the provider's single setting is accessed. Never export settings."""
    def __init__(self):
        self.addon = xbmcaddon.Addon(PROVIDER)

    def read(self):
        return self.addon.getSettingString(SETTING)

    def save_if_empty(self, key):
        # A fresh Addon handle avoids an earlier cached settings snapshot.
        addon = xbmcaddon.Addon(PROVIDER)
        if addon.getSettingString(SETTING):
            raise pairing.ExistingKey()
        if not pairing.valid_key(key):
            raise pairing.InvalidRequest()
        accepted = addon.setSettingString(SETTING, key)
        if not accepted or xbmcaddon.Addon(PROVIDER).getSettingString(SETTING) != key:
            raise pairing.PairingError("Kodi could not confirm that the provider saved the key. Check the provider settings privately.")


class UI:
    def __init__(self):
        self.dialog = xbmcgui.Dialog()
        self.monitor = xbmc.Monitor()
        self.progress = None
        self.message = ""
        self.deadline = 0
        self.last_second = None

    def status(self, message, guard):
        self.close()
        self.message = message
        self.deadline = guard.deadline
        progress = xbmcgui.DialogProgress()
        progress.create(TITLE, message)
        self.progress = progress
        self.last_second = None

    def cancelled(self):
        if self.monitor.abortRequested():
            return True
        if self.progress is not None:
            if self.progress.iscanceled():
                return True
            remaining = max(0, int(self.deadline - time.monotonic() + 0.999))
            if remaining != self.last_second:
                self.last_second = remaining
                percent = min(100, max(0, int(100 * (1 - remaining / pairing.TTL))))
                self.progress.update(percent, "{}\nExpires in {} seconds.".format(self.message, remaining))
        return False

    def close(self):
        if self.progress is not None:
            progress, self.progress = self.progress, None
            progress.close()

    def confirm(self, message, guard, yeslabel):
        guard.check()
        self.close()
        approved = self.dialog.yesno(TITLE, message, nolabel="Cancel",
                                     yeslabel=yeslabel,
                                     autoclose=max(1, int(guard.seconds() * 1000)),
                                     defaultbutton=xbmcgui.DLG_YESNO_NO_BTN)
        guard.check()
        return approved

    def notice(self, message):
        self.close()
        if not self.monitor.abortRequested():
            self.dialog.ok(TITLE, message)


def send(ui, provider):
    if not ui.dialog.yesno(
            TITLE,
            "Share your configured MDBList API key with ONE device you own on your private local network? "
            "You must approve the request again before the key is sent.",
            nolabel="Cancel", yeslabel="Start pairing",
            defaultbutton=xbmcgui.DLG_YESNO_NO_BTN):
        raise pairing.Cancelled()
    address = pairing.private_address(xbmc.getIPAddress())
    context, code = pairing.server_context(xbmcvfs.translatePath("special://temp/"))
    pin = pairing.new_pin()
    guard = pairing.Guard(time.monotonic() + pairing.TTL, ui.cancelled)
    with pairing.open_listener(address) as listener:
        ui.status("On the receiving device, open MDBList pairing > Receive.\n"
                  "Address: {}   PIN: {}\nVerify all groups: {}".format(address, pin, code),
                  guard)

        def approve(peer, approval_guard):
            accepted = ui.confirm(
                "A device at {} entered the one-time PIN. "
                "Approve ONLY if you just compared the verification code on your receiving device "
                "and it matches {} exactly.\nShare your MDBList key with this device?".format(peer, code),
                approval_guard, "Share key")
            if accepted:
                ui.status("Approved. Waiting for the receiving device to save the key.", approval_guard)
            return accepted

        pairing.serve(listener, context, pin, guard, approve, provider.read)
    ui.notice("Pairing complete. The receiving device confirmed that it saved the key. The listener is closed.")


def receive(ui, provider):
    if provider.read():
        raise pairing.ExistingKey()
    if not ui.dialog.yesno(
            TITLE,
            "Receive an MDBList API key from your own configured Kodi device? "
            "Start Share on that device first. Existing keys will not be overwritten.",
            nolabel="Cancel", yeslabel="Continue",
            defaultbutton=xbmcgui.DLG_YESNO_NO_BTN):
        raise pairing.Cancelled()
    ip = ui.dialog.input("Sender's private IPv4 address", type=xbmcgui.INPUT_ALPHANUM)
    if not ip:
        raise pairing.Cancelled()
    ip = pairing.private_address(ip.strip())
    pin = ui.dialog.input("Sender's 8-digit one-time PIN", type=xbmcgui.INPUT_ALPHANUM)
    if not pin:
        raise pairing.Cancelled()
    if not pairing.valid_pin(pin):
        raise pairing.PairingError("Enter the exact 8 digits shown on the sender, including any leading zeros.")
    guard = pairing.Guard(time.monotonic() + pairing.TTL, ui.cancelled)
    ui.status("Connecting to the sender on your local network.", guard)

    def verify(code, verify_guard):
        return ui.confirm(
            "Compare all five groups with the verification code CURRENTLY displayed on your sender:\n{}\n"
            "Do not continue if any group differs or you cannot see the sender. "
            "Continue only if every group matches exactly.".format(code),
            verify_guard, "All groups match")

    def waiting():
        ui.status("Waiting for the sender's local approval. Cancel to stop pairing.", guard)

    with pairing.connect(ip, guard) as raw:
        confirmed = pairing.receive(raw, pin, guard, verify, provider.save_if_empty, waiting)
    # Refresh is best-effort; never make a saved key appear to have failed.
    try:
        xbmcgui.Window(10000).setProperty("TMDbHelper.Widgets.Reload", str(int(time.time())))
    except Exception:
        pass
    message = ("MDBList key saved. Restart Kodi, then check both movie and TV streaming charts. "
               "The sender's key was not changed.")
    if not confirmed:
        message += " The sender may not have received confirmation; do not pair again if the key is already present."
    ui.notice(message)


def main(action):
    ui = UI()
    try:
        # No listener on loopback, just an OS-released local action lock.
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as lock:
            try:
                lock.bind(("127.0.0.1", LOCK_PORT))
            except OSError:
                raise pairing.PairingError("Another pairing action is running, or the local lock is unavailable.") from None
            if action not in ("send", "receive"):
                raise pairing.PairingError("Open a pairing action from KODI Personal Setup's settings.")
            try:
                provider = Provider()
            except Exception:
                raise pairing.PairingError("Install and enable TMDbHelper Sync - MDbList before pairing.") from None
            (send if action == "send" else receive)(ui, provider)
    except pairing.ExistingKey:
        ui.notice("An MDBList key is already configured on this device. Nothing was overwritten. Use the existing key.")
    except pairing.Cancelled:
        ui.notice("Pairing cancelled. The session is closed.")
    except pairing.Denied:
        ui.notice("Pairing was declined or the PIN did not match. Start a new session if needed.")
    except pairing.Expired:
        ui.notice("Pairing expired. Start a new session on both devices.")
    except pairing.Unconfirmed:
        ui.notice("The sender did not receive confirmation. Check the receiving device privately; do not repeat if it already has a key. The session is closed.")
    except pairing.InvalidRequest:
        ui.notice("Pairing did not complete. The peer disconnected or the request was invalid. Check the receiving device before retrying.")
    except pairing.PairingError as exc:
        # Only fixed, locally constructed user-facing strings (never remote data).
        ui.notice(str(exc) or "Pairing did not complete. Start a new session if needed.")
    except Exception:
        # Do not log exceptions, tracebacks, settings, peer messages, PINs or keys.
        ui.notice("Pairing could not complete. Check both add-ons, the local network and TLS availability. Check the receiving device before retrying.")
    finally:
        ui.close()


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) == 2 else "")
