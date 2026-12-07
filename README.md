# APK Grabber

Paste a Play Store link → get an XAPK, a merged single APK, an APKS (for SAI), or the raw split files.

## One-time setup

```bash
brew install apkeep          # download engine (EFF)
python3 apk_grabber.py       # run it
```

Also needed for the **Single APK (merged)** option only:
- **Java** – found automatically from JAVA_HOME, Unity's bundled OpenJDK, or Android Studio
- **Android build-tools** (apksigner, zipalign, aapt2) – found in ~/Library/Android/sdk or Unity's bundled SDK
- **APKEditor** – downloaded automatically on first merge

Open **Settings → Tools** to see what was detected.

If Tkinter is missing (Homebrew Python): `brew install python-tk`

## Google Play account
1. Use a throwaway Google account.
2. Settings → Google account → type the email → **Sign in with Chrome (automatic)**.
3. A dedicated Chrome window opens on Google's device-setup page. Sign in with that account and tap **I agree**. The app grabs the one-time `oauth_token`, exchanges it with apkeep, and saves the `aas_et/...` token to your Keychain. Nothing to copy.
4. This window uses its own saved profile, so you stay signed in — next time it's just **pick the account → I agree**, no password. It can't reuse your normal Chrome profile: Chrome blocks this on your default profile for security.
5. Switched to a different account, or it got stuck on the wrong one? Click **Switch / reset account** to wipe the saved sign-in and start fresh.
6. If the automatic way fails, use the manual steps under it (DevTools → Application → Cookies → `oauth_token`). OAuth tokens are single-use, so always get a fresh one.

No account? Pick **APKPure** as the source.

### Region-locked apps
Google Play availability follows your Google **account's country** (fixed when the account was made) — it can't be changed from this app, and no VPN or device profile overrides it. When Play has nothing, APK Grabber automatically retries via **APKPure**, which mirrors APKs worldwide and ignores Play region-locks. Turn this off with Settings → Google account → *auto-try APKPure*. To get the real Play build of a region-locked app (original signature, updatable), you need a Google account whose Play country is a region where the app is offered.

## Output formats
| Format | Install on phone | Updates over the Play version? |
|---|---|---|
| XAPK | SAI or APKPure app | Yes (original signature) |
| Single APK (merged) | Tap to install | No (re-signed) |
| APKS | SAI | Yes |
| Raw files | `adb install-multiple *.apk` | Yes |

Games with OBB files: the XAPK carries them; other formats save an `_obb` folder to copy to `/sdcard/Android/obb/`.

## Troubleshooting
- **Nothing was downloaded**: not on Play for your account and not on APKPure. Region-locked (see above), paid/DRM, or device-locked — try another device profile in Settings.
- **Merged APK crashes**: the app checks its own signature or Play Integrity. Use XAPK instead.
- Paid and DRM apps can't be downloaded.
