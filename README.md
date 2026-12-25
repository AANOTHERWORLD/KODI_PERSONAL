# KODI_PERSONAL

A lightweight, self-updating Kodi build for home theatre PCs and low-powered
streamers (ONN Google TV box 2-3 GB, NVIDIA Shield 3+ GB). It is a thin personal
layer on top of Arctic Fuse 3 + TMDb Helper + Trakt, installed and kept in sync
from this one repo. Nothing secret is stored here; accounts are authenticated on
each device. The setup service detects RAM at startup and applies a device-tier
profile: lite for 2-3 GB devices (smaller texture caps for headroom), full for
3+ GB devices (higher texture caps, audio passthrough, hub preloading for richer
visuals).

For the design and reasoning see the project notes; for the theme see
[docs/THEME_THOUGHTSTREAM.md](docs/THEME_THOUGHTSTREAM.md).

## Deploy to a new device

For the clean step-by-step, follow [docs/FIRST_RUN.md](docs/FIRST_RUN.md); it is
the canonical first-run guide and is kept current. The summary below is the same
flow in brief.

You only do this once per device. The single source is the repository addon; it
pulls in the whole stack, and the setup service applies the theme, menu, and
settings on every start.

1. Kodi: Settings > System > Add-ons > turn on **Unknown sources** and confirm.
   Set **Update official add-ons from** to **Any repositories** and **Updates**
   to **Install updates automatically** so the build's newer dependencies can
   install. Only enable this if you trust your configured repositories.
2. Settings > File manager > **Add source** > `<None>` and enter, with the
   trailing slash:
   ```
   https://aanotherworld.github.io/KODI_PERSONAL/
   ```
   Name it `kodipersonal` and select OK.
3. Settings > Add-ons > **Install from zip file** > `kodipersonal` > `repo.zip`.
   This installs **KODI_PERSONAL Repository**.
4. Settings > Add-ons > **Install from repository** > KODI_PERSONAL Repository >
   Program add-ons (or Services) > install **KODI Personal Setup**.
   Installing it automatically pulls the rest of the stack from the aggregated
   repo: Arctic Fuse 3, TMDb Helper and its Trakt and MDbList provider add-ons,
   SkinVariables, the jurialmunkey module, Red Light, and ResolveURL. The setup service also re-checks the stack
   on every start and heals anything the installer missed.
5. Set the skin to **Arctic Fuse 3** if it did not switch automatically
   (Settings > Interface > Skin), then restart Kodi twice. On the first start the
   setup service applies the ThoughtStream colours and background, the home menu
   (Discover, For You, Netflix, Max, Apple TV+, Disney+, Prime Video), the skin settings, and the
   view types. On the second start, it runs with everything active.

That is the whole bootstrap. The setup service applies the build automatically;
complete the per-device account connections below before checking the lists.

## Per-device sign-in (never stored in the repo)

Do these once on each device. They are personal credentials and are kept out of
the build on purpose.

- **Trakt**: authorize it in TMDb Helper (TMDb Helper settings > Services >
  Trakt settings, which opens the TMDb Helper Trakt provider add-on; since TMDb Helper
  6.20 the token lives there), and in Red Light (Red Light settings > Accounts >
  Trakt, then Yes to Trakt as the Watched Status Provider). Those are the only
  two Trakt connections the build uses, which fits Trakt's connected-app limit
  for free accounts; the official Trakt add-on is disabled by the service. The
  build already selects Trakt as TMDb Helper's sync source. TMDb Helper's token
  powers Continue Watching, Up Next, New From My Shows and the watchlist in For
  You, and the recommendation rows in Discover.
- **MDBList**: existing devices keep their configured API key. From setup
  0.9.11 onward, use **KODI Personal Setup > Configure > MDBList pairing** on
  both devices on the same private local network. Select **Share from a
  configured device** on the existing device and **Receive on a new device**
  on the new one. Enter only the displayed local address and one-time PIN;
  compare the entire verification code, then approve on the sender.
  The session expires after three minutes. Restart the receiver and check
  both movie and TV streaming charts. See [private pairing](docs/MDBLIST_PAIRING.md).
  If you cannot pair, enter your own key privately in TMDb Helper settings >
  Services > MDbList > Open settings > MDbList API > MDbList API key, then Apply.
  MDBList powers four of five provider rows, Discover's Top Streaming Today
  rows, and extra ratings. No credentials are shipped or shared automatically.
- **Debrid (Premiumize)**: authorize it in ResolveURL settings (Universal
  Resolvers > Premiumize). Red Light is the source layer and plays through it.

## For You series autoplay (0.9.12)

Start from any series-capable For You row: Continue Watching, Up Next, New From
My Shows, or Watchlist. The setup retains that native row's original TV series
order, continues aired unwatched episodes across seasons and advances to the
next series only after proving catch-up. It does not re-list Up Next to infer
the source. The existing autoplay safety settings remain; movies are unchanged.
See [For You autoplay](docs/FOR_YOU_AUTOPLAY.md) for the private candidate,
limitations, Trakt authorization requirements and testing checklist.

## Updating devices

Nothing to do by hand. Devices update add-ons from the repo on Kodi's normal
schedule; to pull immediately use Settings > Add-ons > **Check for updates**.
When the setup service updates, it reapplies the theme and rebuilds the menu on
the next start, including migrating away from any old menu slots.

For a known version baseline, upgrade checks and rollback guidance, see
[docs/COMPATIBILITY.md](docs/COMPATIBILITY.md).

## Changing the build (maintainer workflow)

Edit once, push once, and every device follows.

1. Edit the blueprint or assets under `src/` (the menu lives in
   `src/service.kodipersonal.setup/resources/config/lists.json`).
2. Bump the `version` in that add-on's `addon.xml`.
3. Run the two generators (Python 3):
   ```
   python3 _tools/generate_menu.py
   python3 _tools/generate_repo.py
   ```
4. Commit and push to `main`. Devices pick it up on their next update check.

## Troubleshooting

- **Repo will not install in step 3**: use the folder URL with the trailing
  slash, and if Kodi shows the source empty, remove and re-add it (it caches the
  old listing), or restart Kodi.
- **Menu or theme did not change after an update**: make sure the add-on actually
  updated, then restart Kodi once. The setup service forces a SkinVariables
  rebuild only when something changed.
- **A required add-on is missing**: the setup service retries the dependency
  check on every start; you can also install it by hand from the repository.
- **Streaming charts or provider rows show No Results**: confirm the API key
  is configured in the MDbList provider add-on. A missing API key can produce
  `NoneType` / `get_response` errors in Kodi's log while Trakt rows still work.
  See [the first-run troubleshooting guide](docs/FIRST_RUN.md#if-something-is-off).
- **Logs**: the setup service writes to its own profile folder,
  `addon_data/service.kodipersonal.setup/kodipersonal.log`. On Android that is
  under `Android/data/org.xbmc.kodi/files/.kodi/userdata/`. Look there to see
  what it applied, or for a dependency or copy warning.

## Provider discovery rows

The provider hubs use the respective MDBList catalog for **New Movies** (first
digital release, not the date an older title joined a service) and **Latest
Series** (last aired episode, including returning shows). These two rows inherit
the MDBList catalogs' inclusion rules and limits. **Trending Series** and
**Trending Movies** use the weekly JustWatch U.S. chart for that provider, up to
20 chart entries before TMDb ID matching. **Top Rated**, Discover and For You
retain their prior sources. The settings and API key remain per the existing
MDBList provider setup.

Validate a candidate on Kodi before release: open all five provider hubs, verify
that Latest Series includes a returning show also near the top of its MDBList
catalog, then compare both Trending rows with the corresponding provider on the
official JustWatch chart. Do not infer availability of older catalog additions
from the first digital release date. Run the local route test with
`python3 -m unittest discover -s _tools`.

## KODI Personal Setup 0.9.12

See [For You autoplay](docs/FOR_YOU_AUTOPLAY.md) for row behavior, compatibility, rollback and verification. [MDBList pairing](docs/MDBLIST_PAIRING.md) remains included.
