# Release Packaging

This document describes the Stage 2 packaging/release artifacts for **Universal Miner Sweetspot**.

## Build source rule

**Build from clean committed source only.**

- Run release packaging from a clean Git checkout (CI tag/dispatch checkout or a clean local clone).
- Do not package local/uncommitted files, scratch artifacts, old EXEs, or files from a dirty working tree.
- The GitHub Actions workflow `.github/workflows/release-packages.yml` checks out the repository source and builds from that clean checkout.

## Artifact naming

Artifacts are named:

`Universal-Miner-Sweetspot-$VERSION-<platform>-<kind>.<ext>`

Examples:

- `Universal-Miner-Sweetspot-1.2.3-windows-portable.exe`
- `Universal-Miner-Sweetspot-1.2.3-windows-installer.exe`
- `Universal-Miner-Sweetspot-1.2.3-macos-unsigned-app.zip`
- `Universal-Miner-Sweetspot-1.2.3-macos-unsigned.dmg`
- `Universal-Miner-Sweetspot-1.2.3-linux-x86_64.tar.gz`
- `Universal-Miner-Sweetspot-1.2.3-linux-amd64.deb`
- `Universal-Miner-Sweetspot-1.2.3-linux-x86_64.AppImage` (attempted; may be absent if AppImage build fails)

## Platform install instructions

### Windows

**Portable EXE**
1. Download `Universal-Miner-Sweetspot-$VERSION-windows-portable.exe`.
2. Verify checksum (see below).
3. Place the EXE in its own folder and run it. Double-click opens the web console; CLI is also available:

   ```powershell
   .\Universal-Miner-Sweetspot-$VERSION-windows-portable.exe --help
   ```

**Inno Setup installer**
1. Download `Universal-Miner-Sweetspot-$VERSION-windows-installer.exe`.
2. Verify checksum.
3. Run the installer and follow prompts. It installs the portable EXE as `Universal-Miner-Sweetspot.exe`.

### macOS (unsigned)

The macOS `.app` zip and DMG are **unsigned and not notarized**.

1. Download `Universal-Miner-Sweetspot-$VERSION-macos-unsigned-app.zip` or `Universal-Miner-Sweetspot-$VERSION-macos-unsigned.dmg`.
2. Verify checksum.
3. Install/unzip `Universal-Miner-Sweetspot.app`.
4. If Gatekeeper blocks it:
   - Right-click (or Control-click) the app and choose **Open**, then **Open**.
   - Or allow it in **System Settings > Privacy & Security**.
   - Advanced: remove quarantine attribute:

     ```bash
     xattr -dr com.apple.quarantine "/Applications/Universal-Miner-Sweetspot.app"
     ```

5. CLI smoke check:

   ```bash
   "/Applications/Universal-Miner-Sweetspot.app/Contents/MacOS/Universal-Miner-Sweetspot" --help
   ```

**Gatekeeper warning:** Unsigned/unnotarized builds can trigger macOS security warnings. Only run builds from trusted release sources and verify checksums.

### Linux

**Tarball**
1. Download `Universal-Miner-Sweetspot-$VERSION-linux-x86_64.tar.gz`.
2. Verify checksum.
3. Extract and run:

   ```bash
   tar -xzf Universal-Miner-Sweetspot-$VERSION-linux-x86_64.tar.gz
   chmod +x Universal-Miner-Sweetspot
   ./Universal-Miner-Sweetspot --help
   ```

**DEB (Debian/Ubuntu amd64)**
1. Download `Universal-Miner-Sweetspot-$VERSION-linux-amd64.deb`.
2. Verify checksum.
3. Install:

   ```bash
   sudo dpkg -i Universal-Miner-Sweetspot-$VERSION-linux-amd64.deb
   Universal-Miner-Sweetspot --help
   ```

**AppImage (attempted)**
- The workflow attempts to build an AppImage. If present, verify checksum, `chmod +x`, and run it.
- If absent, use tar.gz or DEB; AppImage packaging can be environment-sensitive.

## Checksums

Each platform job generates a `SHA256SUMS-*.txt` file. The workflow also publishes a combined `SHA256SUMS.txt`.

Verify before installing:

```bash
# Linux/macOS
sha256sum -c SHA256SUMS.txt --ignore-missing
# or
shasum -a 256 -c SHA256SUMS.txt
```

```powershell
# Windows PowerShell
Get-FileHash .\Universal-Miner-Sweetspot-$VERSION-windows-portable.exe -Algorithm SHA256
# Compare against the hash in SHA256SUMS.txt
```

## Paid signing/notarization

This Stage 2 packaging flow produces **unsigned** artifacts by default.

For production/trusted distribution, consider paid signing/notarization:

- **Windows:** Authenticode code-signing certificate (OV/EV). Sign EXE and installer before publishing.
- **macOS:** Apple Developer Program membership, Developer ID Application certificate, `codesign`, notarization with `notarytool`, and stapling. Required for smooth Gatekeeper experience.
- **Linux:** Optional GPG-signing of checksums/packages; AppImage signing where applicable.

Signing/notarization credentials, certificates, and Apple accounts are intentionally not included in this repo/workflow.

## Limitations

- macOS artifacts are unsigned/unnotarized and will show Gatekeeper warnings.
- AppImage is best-effort (`continue-on-error`) and may not be produced on every run.
- Builds include data files `config.json`, `royal_R_3d_loop.gif`, and `brand.mp4` only when present in the clean checkout.
- Untracked local assets (e.g., TikTok icon/logo files not committed) are not included by clean CI builds.
- PyInstaller bundles are environment-specific; smoke tests cover `--help` and expected `scan`/`discover` commands, not full hardware integration.
- Do not treat local dirty-worktree binaries as release artifacts.
