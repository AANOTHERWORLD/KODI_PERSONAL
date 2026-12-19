# Compatibility and update checks

## Observed laptop baseline (2026-12-19)

Kodi 21.3 (Omega, macOS arm64) with setup service 0.9.9 was installed from
KODI_PERSONAL Repository 1.4.0. The locally installed critical add-ons matched
the current Omega repository index (and Kodi's freshly checked repository
cache):

| Component | Version |
|---|---|
| Arctic Fuse 3 | 3.8.6 |
| TMDb Helper | 6.22.9 |
| SkinVariables | 2.3.23 |
| Jurialmunkey module | 0.2.41 |
| TMDb Helper MDBList provider | 1.1.5 |
| TMDb Helper Trakt provider | 1.3.8 |
| InfoTagger | 0.1.0 |
| TextureMaker | 0.2.11 |

Discover, Netflix New Movies and Latest Series populated after configuring
the MDBList key and restarting. Trakt Up Next contained 20 shows. Transient
MDBList and Trakt network timeouts did not indicate a rejected API key.

The AF3 3.8.6 generator defined measured label widths for positions 0-3 only,
while the build's 0.9.9 patch moved positions 4 and 5 to the left text tabs.
Disney+ and Prime Video consequently overlapped. Setup 0.9.10 extends the
generator's missing label/disabled lookups, measured widths and submenu
offsets, preserving native definitions. It forces a rebuild even when the
left/right split was already patched. It does not change list routes,
account settings, or upstream add-on versions. The regression tests pass
against AF3 3.8.6's actual generator input and simulated future changes.

## Before releasing a change

1. Compare the currently installed versions with the appropriate Kodi
   repository index, including the Omega upstream add-on versions above.
   Do not assume a higher version is compatible merely because it installs.
2. Inspect `kodipersonal.log` and Kodi's own log for dependency failures,
   hotfixes that stand down because upstream changed, and menu-generator
   warnings. Do not share credentials or raw unredacted logs.
3. Run `python3 -m unittest discover -s _tools`. Verify that the AF3 text-tab
   widths exist for all six active hub positions and the patch is idempotent.
4. Validate visually in Kodi: Discover charts, For You / Up Next, all five
   provider hubs and both Disney+ and Prime Video navigation labels. Check that
   the Options button remains reachable, and restart once to verify persistence.
   Playback and watched-status sync are separate from metadata list checks.
5. When changing the setup add-on, bump its version and package it using the
   maintainer workflow in the README. Commit the source, versioned ZIP,
   add-on index and index checksum together.

## If an upstream update breaks layout or metadata

Preserve the last known working version and user data. Diagnose the actual
failing component before disabling updates, downgrading, clearing a cache, or
changing credentials. Use Kodi's add-on information / Versions dialog to see
available versions and the setup-service logs to determine whether its menu
and dependency checks reapplied successfully. Previous setup release ZIPs
remain in this repository, but rolling back only the setup service does not
necessarily undo modifications to an upstream skin. If the upstream skin
itself must be restored, first back up the profile and verify that the older
version is available and compatible; do not remove account data.

Kodi's security updates should not be disabled indiscriminately. Test a
major Kodi upgrade separately from this Omega build. A successful check on
macOS does not certify Android or every future upstream release.
