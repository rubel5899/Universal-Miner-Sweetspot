Universal Miner Sweetspot for macOS
===================================

NOT RUNTIME-TESTED ON A REAL MAC.
This package was checked statically on Windows only: ZIP integrity, plist
parse, shell syntax, Mach-O headers, file presence and hashes. Launcher
execution, bundled Python startup, browser launch, Gatekeeper/quarantine
behaviour, ad-hoc codesign and first-run dialogs are UNVERIFIED.

1. Unzip this archive on the Mac (double-click the ZIP).
2. Move "Universal Miner Sweetspot.app" to Applications if you like.
3. Double-click it. It starts the local console and opens the browser.

The console binds to 127.0.0.1 only. Miner-control routes are not exposed
to other devices on the LAN, and no LAN opt-in is supported.

First run: macOS may say the app is from an unidentified developer because
it is not Apple-signed. Right-click the app -> Open -> Open (once). If it
still refuses, run these in Terminal (paste one line at a time):

    xattr -cr "/path/to/Universal Miner Sweetspot.app"
    codesign --force --deep --sign - "/path/to/Universal Miner Sweetspot.app"

These workarounds are documented, not runtime-verified. Neither command
needs Python or an internet connection.

Data (runs, devices, network report) is kept in:
    ~/Library/Application Support/Universal Miner Sweetspot

No Python installation or internet connection is needed on the Mac.
This bundle contains both Apple Silicon and Intel Python runtimes.
