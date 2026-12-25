# KODI_PERSONAL setup card

Source URL (step 2):

    https://aanotherworld.github.io/KODI_PERSONAL/

1. Settings > System > Add-ons > turn on Unknown sources.
2. Settings > File manager > Add source > paste the URL above (keep the trailing slash) > name it kodipersonal.
3. Settings > Add-ons > Install from zip file > kodipersonal > repo.zip.
4. Install from repository > KODI_PERSONAL Repository > install KODI Personal Setup (say yes to add-ons).
5. Settings > Interface > Skin > Arctic Fuse 3 (if not already).
6. Restart Kodi twice. First browse is slow once, that is normal.
7. Sign in: Trakt in TMDb Helper (Settings > Accounts > Trakt) and in Red Light (Accounts > Trakt, Yes to Watched Status Provider), and Premiumize (ResolveURL > Universal Resolvers).

8. MDBList: in KODI Personal Setup > Configure > MDBList pairing (0.9.11+ on both devices), choose Share on your configured device and Receive on your new device. Enter the local address and PIN; compare every verification-code group on both screens and approve Share on the sender. Same private LAN; three-minute expiry. If pairing is unavailable, configure your own key privately in TMDb Helper > Services > MDbList > Open settings. Restart the receiver; check both streaming chart widgets.

9. For You autoplay (0.9.12+): start from any series-capable For You row. Confirm remaining episodes continue across seasons, then the next series in that original row. Cancel or stop to end the fallback. See [For You autoplay](FOR_YOU_AUTOPLAY.md).

Done. Devices update themselves after this. See [private pairing](MDBLIST_PAIRING.md).
