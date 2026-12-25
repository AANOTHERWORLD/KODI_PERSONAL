# KODI Personal Setup 0.9.12

Update KODI Personal Setup through the AANOTHERWORLD repository. Let Setup finish, restart Kodi and wait for fresh widgets. Check Configure → Autoplay if a previous watchdog turned it off. This release includes [MDBList pairing](MDBLIST_PAIRING.md). Run the local tests with `python3 -B -m unittest discover -s _tools -v`.

## Expected behavior

Start from Continue Watching, Up Next, New From My Shows or a TV card in Watchlist. The first occurrence of each show on that loaded page sets the order. A later widget refresh cannot reorder a running chain. Normal season and episode navigation carries the card’s identity. Movies, unmarked plays and other hubs do not start a chain.

After a natural end, the service allows Red Light to continue first. A verified adjacent episode of that show retains the row. Otherwise, after eight quiet seconds, Setup checks the show’s seasons and episodes in the background. It searches forward from the finished episode. It skips watched episodes and future air dates, then tries the earliest aired unwatched episode of the next series. Specials are included only when starting in season zero of the current show. Availability means aired according to catalog dates. Red Light still has to resolve a playable source.

Stop, playback error, countdown cancellation or declined confirmation ends the fallback. Defaults are ten seconds, confirmation after three automatic starts and no wrap. Native Red Light playback is independent. Its verified transitions count toward the next Setup confirmation, but Setup cannot intercept a stream Red Light starts itself. A Setup launch without a start after 90 seconds disables autoplay on that device. The worker ignores late results. Kodi may finish an outstanding directory call after cancellation.

## Integration and limits

Setup backs up and inserts guarded hooks into TMDb Helper’s container.py, router.py and play_player.py and adds kodipersonal_rows.py when installed. Unsupported anchors leave native paths in place. Setup rechecks on startup and idle maintenance. To remove hooks, disable Setup and reinstall the matching original TMDb Helper before restoring the earlier Setup build and widgets. Downgrading Setup alone may leave hooks in place.

Snapshot files contain show IDs, titles, row and creation time in the Setup profile. The latest 64 are retained for up to a day on cleanup. An active chain uses its in-memory copy. An expired card, an action that bypasses the marked path, conflicting metadata or an ambiguous handoff can leave playback manual. No guessing from a generic Up Next list. A blank widget has no order to capture.

Watch indicators, selected Trakt watched provider, valid authorization and a successful request-specific native watched sync are required for fallback. A 401 requires attention to the affected Trakt sign-in. This update does not repair credentials. Missing, gapped, visibly truncated or failed catalogs stop the chain. Undetectably stale provider metadata remains possible. See kodipersonal.log entries beginning with Autoplay:.

## Device checks still needed

1. On each row start A with eight aired episodes across two seasons. Let watch updates reorder the widget. Verify A finishes through eight, then B starts at its first available unwatched episode, then C. Check that native handoffs produce no duplicate launch.
2. Try Watchlist via seasons, a calendar episode, a Watchlist movie and Continue Movies. Only the series should chain. Verify Stop, cancel and Still watching.
3. Check an unavailable provider and failed source resolution. Confirm no unrelated row starts. Check the existing MDBList key and streaming charts remain intact. See MDBLIST_PAIRING.md for pairing instructions.
