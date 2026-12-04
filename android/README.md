# Universal Universal Miner Sweetspot Android Companion

Genuine Android companion app (Kotlin, Android Studio/Gradle) for AxeOS/ESP-Miner compatible miners on the local network.

## What works (implemented)
- Manual add by miner IP.
- Local /24 scan for AxeOS devices responding to `GET /api/system/info`.
- Device detail screen: hostname, model, firmware, hashrate, power, temp, voltage, frequency, fan, uptime, shares.
- Refresh status.

## Not implemented / intentionally limited
- No remote sweep/apply controls from mobile in v1 (safety). Desktop Universal Miner Sweetspot supports broader adapter/sweep workflows; Android v1 currently implements AxeOS/ESP-Miner discovery and status.
- No cloud account, no telemetry.
- Discovery is best-effort local-network probing; firewalls/network isolation can block it.

## Build
Requires Android SDK + JDK 17. In CI, use `.github/workflows/android-build.yml`.

Local (if Android Studio/SDK installed):
```bash
cd android
gradle assembleDebug
gradle assembleRelease
```

## Permissions
- `INTERNET` for local miner HTTP API.
- `ACCESS_NETWORK_STATE` / `ACCESS_WIFI_STATE` for network awareness.

## Compatibility target
- Android 7.0+ (minSdk 24), targetSdk 34.
- Phones and tablets, portrait/landscape.
