# Universal Miner Sweetspot v$VERSION - Release Notes (Draft)

> Draft template. Replace placeholders before publishing. Build from **clean committed source only**.

## Highlights

- <!-- Add user-facing highlights -->

## Assets

| Platform | Artifact | Notes |
|---|---|---|
| Windows | `Universal-Miner-Sweetspot-$VERSION-windows-portable.exe` | Portable single EXE |
| Windows | `Universal-Miner-Sweetspot-$VERSION-windows-installer.exe` | Inno Setup installer |
| macOS | `Universal-Miner-Sweetspot-$VERSION-macos-unsigned-app.zip` | Unsigned .app zip; Gatekeeper warning applies |
| macOS | `Universal-Miner-Sweetspot-$VERSION-macos-unsigned.dmg` | Unsigned DMG; includes Gatekeeper README |
| Linux | `Universal-Miner-Sweetspot-$VERSION-linux-x86_64.tar.gz` | Portable tarball |
| Linux | `Universal-Miner-Sweetspot-$VERSION-linux-amd64.deb` | Debian/Ubuntu amd64 package |
| Linux | `Universal-Miner-Sweetspot-$VERSION-linux-x86_64.AppImage` | Best-effort; may be absent |
| All | `SHA256SUMS.txt` | Combined SHA256 checksums |

## Install

### Windows
- Portable: download the portable EXE, verify checksum, run it.
- Installer: download installer EXE, verify checksum, run installer.

### macOS (unsigned)
- Download zip or DMG, verify checksum.
- Right-click > Open on first launch, or allow in System Settings > Privacy & Security.
- See `docs/RELEASE_PACKAGING.md` for Gatekeeper details.

### Linux
- Tarball: extract, `chmod +x`, run `./Universal-Miner-Sweetspot --help`.
- DEB: `sudo dpkg -i Universal-Miner-Sweetspot-$VERSION-linux-amd64.deb`.
- AppImage (if present): `chmod +x` and run.

## Verification

Verify downloads against `SHA256SUMS.txt` before installing.

```bash
sha256sum -c SHA256SUMS.txt --ignore-missing
```

## Limitations / Known Issues

- macOS builds are unsigned/not notarized; Gatekeeper warnings are expected.
- AppImage packaging is attempted but not guaranteed.
- Artifacts are built by CI from clean committed source; do not use local dirty-worktree binaries as release artifacts.
- Smoke tests validate CLI startup (`--help` includes `scan`/`discover`), not full miner hardware behavior.
- <!-- Add release-specific known issues -->

## Signing / Notarization

Production releases should use paid code signing/notarization:
- Windows Authenticode signing
- Apple Developer ID signing + notarization + stapling

## Checksums

<!-- Paste SHA256SUMS.txt contents or link release checksum asset -->

```text
<sha256>  Universal-Miner-Sweetspot-$VERSION-windows-portable.exe
<sha256>  Universal-Miner-Sweetspot-$VERSION-windows-installer.exe
<sha256>  Universal-Miner-Sweetspot-$VERSION-macos-unsigned-app.zip
<sha256>  Universal-Miner-Sweetspot-$VERSION-macos-unsigned.dmg
<sha256>  Universal-Miner-Sweetspot-$VERSION-linux-x86_64.tar.gz
<sha256>  Universal-Miner-Sweetspot-$VERSION-linux-amd64.deb
<sha256>  Universal-Miner-Sweetspot-$VERSION-linux-x86_64.AppImage
```
