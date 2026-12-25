# First run: set up the build on a new device

The simple, do-it-once guide for putting this build on another device. Ten
minutes, mostly waiting. You install one thing; it pulls in everything else.

## Before you start

- The device should be running Kodi 21 (Omega). A fresh Kodi is easiest.
- You will sign into your own accounts (Trakt, Premiumize) and configure
  MDBList once on each device. If another device already has your key,
  setup 0.9.11 or later supports a one-time private pairing on your local
  network. No credential is included in the build.

## Steps

1. Kodi: Settings (the gear) > System > Add-ons > turn on **Unknown sources**,
   and confirm the warning. Set **Update official add-ons from** to **Any
   repositories** and **Updates** to **Install updates automatically** before
   installing the build. This allows its newer dependencies to install from
   the personal repository; only enable this if you trust your configured
   repositories.

2. Settings > File manager > **Add source** > `<None>`, and type this exactly,
   including the slash at the end:
   ```
   https://aanotherworld.github.io/KODI_PERSONAL/
   ```
   Name it `kodipersonal` and select OK.

3. Settings > Add-ons > **Install from zip file** > `kodipersonal` > `repo.zip`.
   This installs the KODI_PERSONAL Repository.

4. Settings > Add-ons > **Install from repository** > KODI_PERSONAL Repository >
   install **KODI Personal Setup**. Say yes to the additional add-ons it asks
   for. This one install pulls the whole stack automatically (the skin, TMDb
   Helper and its Trakt and MDbList provider add-ons, Red Light, ResolveURL,
   and the rest). Give it a minute or two.

5. If the skin did not switch on its own, set it: Settings > Interface > Skin >
   **Arctic Fuse 3**. If AF3's setup wizard opens the first time the skin loads,
   back out of it: the build supplies the menu and settings, and clears the wizard
   so it does not come back.

6. **Restart Kodi twice.**
   - First restart: the build copies in the theme, background, home menu, and
     settings, and does a one-time art-cache reset for the performance tuning.
   - Second restart: it runs with everything active.
   The first time you browse after this is slow while artwork re-caches. That is
   normal and only happens once.

## Sign in (once per device)

Trakt limits how many apps a free account can connect, so the build uses
exactly two: Red Light (writes) and TMDb Helper (reads). Do not authorise the
official Trakt add-on; the build disables it.

- **Trakt in Red Light** (marks what you watch as watched): open Red Light's
  settings, Accounts section, and authorize Trakt. When it offers to set Trakt as
  the Watched Status Provider, say Yes. Red Light is the only thing that scrobbles
  in this build, so without this step nothing gets marked watched.
- **Trakt in TMDb Helper** (powers For You, Up Next, the calendar): open TMDb
  Helper's settings > Services > Trakt settings (called Accounts > Trakt in older
  versions; this opens the TMDb Helper Trakt provider
  add-on) and authorize the same Trakt account. This is what makes the personal
  rows work. The build already selects Trakt as TMDb Helper's sync source, so
  there is no provider setup to do.
- **MDBList** (powers Discover's Top Streaming Today and four of the five rows
  on each streaming-provider page): use private pairing if you have an already
  configured Kodi device. Both devices need KODI Personal Setup 0.9.11 or later
  and the enabled TMDbHelper Sync - MDbList provider. Put both devices on the
  same trusted private local network. Open Settings > Add-ons > My add-ons,
  find **KODI Personal Setup**, select **Configure > MDBList pairing**, then
  follow these steps:
  1. On the configured device, choose **Share from a configured device** and
     start the session. Keep the address, PIN and verification code visible.
  2. On the new device, choose **Receive on a new device**. Enter the address
     and eight-digit PIN, including any leading zero. Compare every group of
     the verification code on the two devices; cancel if any group differs.
  3. Approve **Share key** on the configured device only for the request you
     just initiated. The new device saves its key using Kodi's settings API.
     The sender keeps its own key; an existing receiver key is never replaced.
  4. Restart the new device's Kodi and check **Top Streaming Movies Today**
     and **Top Streaming Shows Today**. Pair each additional device separately.
  The session expires after three minutes; choose Cancel on either device to
  stop before the key is saved. See [private pairing](MDBLIST_PAIRING.md) for
  troubleshooting, cancel/expiry behavior and the manual fallback.
  If you do not have an accessible configured device, sign in privately to
  [MDBList Preferences > API Access](https://mdblist.com/preferences/#api).
  Enter your own key in TMDb Helper settings > Services > MDbList > Open settings
  > MDbList API > MDbList API key (Accounts on older versions). Choose Apply
  and restart Kodi. Never put an actual key into the repository or a message.
- **Premiumize / debrid** (for playback): open ResolveURL settings > Universal
  Resolvers > Premiumize, and authorize it. Red Light plays through this.

## For You autoplay (0.9.12 or later)

Start a series from Continue Watching, Up Next, New From My Shows or the
TV entries in Watchlist. Play through the same series' available unwatched
episodes across seasons, then continue to the next series in the original
row. Cancel or stop to end the chain. Movies are unaffected. A Trakt 401,
missing episode data or an unverified source row stops the setup fallback;
fix the independent provider authorization before retrying. See
[For You autoplay](FOR_YOU_AUTOPLAY.md).

## Check it worked

- The home shows Discover, For You, Netflix, Max, Apple TV+, Disney+, and Prime
  Video, with the warm ThoughtStream look. Every provider page has the same rows:
  New Movies, New and Returning Series, Trending Series, Trending Movies, Top
  Rated. Confirm the Top Streaming Shows/Movies Today and provider New Movies,
  Latest Series and Trending rows actually populate after entering your MDbList
  key. Confirm For You and Up Next populate after Trakt sync completes.
- Wherever the clock shows in a header, the temperature follows it (for example
  3:45 PM • 72°F). Open-Meteo finds your location by IP on its first run; to
  change it, open Settings > Services > Weather > Settings for Open-Meteo.
- The Options window has four tiles: Now Playing, Settings, Weather, Add-ons.
- Search goes straight to results, with TV Shows, Movies and People rows.
- Play something. If it finds sources and plays, the source and debrid side is
  good.

## If something is off

- **Discover's streaming charts or the provider lists show No Results, or TMDb
  Helper reports an error:** Make sure the MDbList API key is set in TMDb Helper
  settings > Services > MDbList > Open settings > MDbList API (or Accounts in older versions). On a fresh Kodi
  install, a missing key can cause `AttributeError: 'NoneType' object has no
  attribute 'get_response'` for `mdblist_userlist` or `mdblist_streamingchart` in
  Kodi's log. The menu can be correct and Trakt Up Next can still work while
  these rows fail. Pair privately or enter your own valid key, restart Kodi, and recheck the rows.
  If the key is already configured, check the log for API errors or rate limits.
  A `ConnectionError: MDBList timeout` or `Read timed out` for
  `api.mdblist.com` means Kodi did not receive an API response in time, not that
  the key was rejected. Verify internet connectivity, allow the retry cooldown
  to pass, and reopen a provider page. If Trakt also times out, investigate the
  device's network connection before replacing credentials. Never include API
  keys in shared log excerpts.

- **No sources found when you press play:** Red Light's built-in scrapers need
  Premiumize authorised in ResolveURL (see Sign in). Magneto, the extra scraper
  module, is optional: its upstream source was taken down in October 2026, so
  new devices will not get it and that is expected. Devices that already have it
  keep it and the build still initialises it (`Magneto scraper init done` in
  `kodipersonal.log`).

- **Watched status is not reaching Trakt:** Red Light must be authorized with
  Trakt and have Trakt as its Watched Status Provider (Red Light settings,
  Accounts). The service checks this on every start and hourly, shows a TV
  notification when it is wrong, and logs `Red Light Trakt problem` in
  `kodipersonal.log`. The build disables the official Trakt add-on and keeps
  TMDb Helper scrobbling off on purpose so Red Light is the only scrobbler; do
  not turn those back on, or Red Light will step aside again and nothing will be
  marked. If Trakt refuses a new authorisation, check trakt.tv > Settings >
  Connected Apps: only TMDb Helper and Red Light should be connected.
- **TMDb Helper will not update (InfoTagger version could not be satisfied):**
  InfoTagger comes from Kodi's official repository, and Kodi will not take a
  newer copy from another repository unless allowed. Settings > System >
  Add-ons > **Update official add-ons from** must be **Any repositories** (and
  **Updates** must be **Install updates automatically**). The build asserts both
  on every start from 0.8.2; set them by hand once if a device is behind, then
  Settings > Add-ons > Check for updates.
- **A Trakt login dialog appears on every launch (and Up Next is empty):** TMDb
  Helper has lost its stored Trakt token (it drops it after repeated refresh
  failures). Open TMDb Helper settings > Services > Trakt settings > authorise, once, following the
  code on screen. Up Next rebuilds on the next start. `kodipersonal.log` says
  `TMDb Helper has NO stored Trakt token` while this is the case.
- **Up Next shows nothing (and Trakt is authorised):** TMDb Helper stored an empty sync. Open TMDb
  Helper settings and use **Clear sync data** > **Watched** (under Sync on TMDb
  Helper 6.19 and later), then reload the home screen. The build
  does this once after updating and caps TMDb Helper's sync threads so it
  should not recur.
- **Menu or theme looks wrong / did not appear:** restart Kodi once more. The
  build reapplies itself on every start.
- **An add-on seems missing:** Settings > Add-ons > Check for updates, then
  restart. On a truly clean device this fills any gap.
- **Repo would not install in step 3:** re-add the source in File manager (it can
  cache an empty listing), keep the trailing slash, then retry.
- **Details:** the build logs what it did to
  `addon_data/service.kodipersonal.setup/kodipersonal.log` (on Android, under
  `Android/data/org.xbmc.kodi/files/.kodi/userdata/`).

## Keeping devices in sync

You do not repeat this. After first run, every device updates itself from the one
repo on Kodi's normal schedule, and the build reapplies the theme and menu on
each start. To change the build for all devices, you edit and push once from the
repo; the devices follow.
