# Private, one-time MDBList pairing (introduced in KODI Personal Setup 0.9.11)

## Purpose

Kodi 21.2 (Omega) with TMDbHelper Sync - MDbList 1.1.5 uses the provider setting
`script.module.tmdbhelper.sync.mdblist` / `apikey`. Without a valid key,
Discover's Top Streaming Movies Today and Top Streaming Shows Today can fail
even while Trakt is working. Both chart widgets and their routes are unchanged.
Pairing lets you configure another device you own without typing the API key.

## Update both devices

1. Follow [First run](FIRST_RUN.md) for a fresh installation. Keep Kodi userdata and account credentials on their own devices.
2. Use the AANOTHERWORLD repository to update KODI Personal Setup to 0.9.12 on both devices. This version also includes [For You autoplay](FOR_YOU_AUTOPLAY.md).
3. Verify KODI Personal Setup is 0.9.11 or later and TMDbHelper Sync - MDbList is installed
   and enabled on both devices. Restart Kodi. Do not uninstall the existing
   provider or delete its userdata; that would risk removing the existing key.
   The normal build's existing startup/update defaults policy is unchanged.

## Pair (for example, Shield to onn. Travel TV Stick)

1. Join both devices to the same trusted private IPv4 local network. Guest
   networks, AP/client isolation, VPNs or separate VLANs might prevent a direct
   connection. No web server, public URL, online relay, or router changes needed.
2. On both devices open Settings > Add-ons > My add-ons, find **KODI Personal
   Setup**, then **Configure > MDBList pairing**. On some skins open the
   add-on information page first. If the settings menu is missing, check that
   version 0.9.11 or later is installed on that device.
3. On the configured Shield select **Share from a configured device**.
   Confirm Start pairing. A dialog displays a private IPv4 address, eight-digit
   one-time PIN and five groups of the certificate verification code. Keep it
   open; the session expires three minutes after starting.
4. On the Travel TV Stick select **Receive on a new device**. Confirm, enter
   the address and PIN exactly as shown. Leading zeros matter.
5. On the receiver, compare **every group** of the verification code with
   the code still displayed on the Shield. Select **All groups match** only
   if identical. If a code differs, either screen is inaccessible, or you
   did not initiate the request, cancel. Never approve by guesswork.
6. On the Shield, review the incoming private address and confirm Share key
   only for the receiver you just verified. The sender then transfers its key
   inside the encrypted session. The receiver checks that its key is still
   blank, saves only the provider's `apikey` setting and checks the value using
   Kodi's official settings API. The sender reports success only after an
   acknowledgement. The sender's own key is left unchanged.
7. Restart Kodi on the receiver. Check Discover's Top Streaming Movies Today
   and Top Streaming Shows Today and the provider hub lists. If the listings
   are still empty, check the provider is enabled and your MDBList account
   works, the device has internet access and the API is not rate-limited.
   Never share unredacted logs or settings files.

Pair additional devices separately. There is no persistent pairing record,
remembered PIN, background listener or later synchronization. Rotating the
MDBList API key does not update other devices automatically, and previously
configured receivers are not overwritten. Configure a changed key manually
using your own account's provider settings.

## Cancellation and troubleshooting

- Cancel at any approval/progress screen, or wait for expiry. Before the key
  is saved this leaves the receiver unchanged. The listener closes on cancel,
  expiry, successful authentication (even if later denied), or three failed
  connection/authentication attempts. An individual handshake/request is also
  bounded to 75 seconds. A new attempt needs a fresh session and PIN.
- There is no way to revoke an already saved key via the pairing dialog.
  Cancellation, network loss or expiry after the receiver's settings commit
  can prevent the acknowledgement, but cannot undo that completed write.
  Check the receiving device privately before retrying. If already configured,
  Receive refuses to replace it. Do not delete a working key to troubleshoot.
- If connection fails, check both devices are on the same LAN, the sender
  address is correct, Kodi is still running on the sender, and TCP 49321
  between the two device addresses is allowed on the trusted LAN. Do not
  forward the port or expose it to the internet. A second pairing action on
  the same device is blocked by a local non-listening socket lock.
- If the sender has no key, the session fails without modifying the receiver.
  If the provider settings schema changes or native TLS is unavailable,
  pairing fails closed; use the manual fallback instead.
- Manual fallback: from your own account at
  https://mdblist.com/preferences/#api, retrieve the key yourself and enter it
  privately in TMDb Helper > Services > MDbList > Open settings > MDbList API >
  MDbList API key. Select Apply and restart. Do not disclose the key in chat,
  repository files, ZIPs, screenshots or log excerpts.

## Implementation and privacy model

- Separate settings actions call `pair_mdblist.py`; no startup listener,
  service task, network discovery, cloud account or URL query involving a key.
- Native Python ssl using TLS 1.2 or higher; ephemeral self-signed P-256 X.509
  certificate with a SHA-256 verification code (80 digest bits compared
  out-of-band). The receiver must affirm that all five groups match BEFORE
  it sends its PIN or other application data. This is manual certificate
  pinning, not trust-on-first-use or unverified TLS. The sender checks a
  cryptographically random 8-digit PIN in constant time, limits failed
  attempts and asks the owner for approval before reading the key. It also
  waits for a readiness acknowledgement before reading/sending the credential.
  The sender binds only to its reported RFC1918 private IPv4 address and
  accepts private peer addresses. Local-network access is not a substitute
  for comparing the codes and approving the two dialogs.
- Every data frame is length-bounded, versioned, encrypted and deadline-bound.
  Source certificate private files are restricted to a private temporary
  directory and deleted after native TLS loads them. They contain only an
  ephemeral TLS identity, never an MDBList credential. The three-minute
  monotonic deadline prevents wall-clock changes from extending a session.
- The only credential-specific I/O is the runtime provider setting read/write.
  No credential is logged, displayed, copied to setup settings, sent in a URL,
  or placed in the package. The provider stores the received key in its normal
  Kodi userdata; pairing does not add encryption at rest to the provider.
  Kodi or provider bugs, other programs with device access, user screenshots,
  or unredacted third-party diagnostics are outside this feature's guarantees.
- Vendored MIT-licensed ecdsa 0.19.1, asn1crypto 1.5.1 and six 1.17.0 are used
  to create a single ephemeral certificate without an Android-specific wheel
  or OpenSSL executable. TLS operations use the native SSL implementation,
  not those optional pure-Python cryptographic primitives. See
  `resources/lib/vendor/UPSTREAM.md` in the setup add-on. This is not an
  independent security audit. Review vendored updates before release.

## Tests and deployment checklist

Run from the repository root (without Kodi or any account credentials):

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -W error::ResourceWarning -m unittest discover -s _tools -p 'test_*.py' -v
```

Tested TLS handshake and encrypted framed transfers using real TLS over OS
socket pairs with dummy-only values; also denial, wrong PIN/attempt limits,
verification mismatch, expiry, cancel before readiness, malformed input,
missing sender key, no overwrite, lost confirmation and unchanged widgets.
Kodi API behavior is mocked. The isolated TCP loopback test passed separately on localhost. Real LAN connectivity, Kodi provider persistence across restarts and chart responses still need a two-device test.

## Device verification

On both devices try cancel, an incorrect PIN, then matching verification codes and approval. Check that the existing key is preserved, normal behavior resumes after restart and both charts populate. Leave the provider installed throughout.
