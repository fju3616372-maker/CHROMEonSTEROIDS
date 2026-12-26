# Chrome on Steroids v0.11

<!-- SUMMARY_START -->
> **Refined Live Voice controls with automatic post-speech listening and display toggles, isolated extension message buses with async reply correlation and i18n support, comprehensive security hardening across WebView, extensions, updater, DNS, and localhost AI bridge, plus 6 new Help Center guides (62 total).**
<!-- SUMMARY_END -->

---

## Highlights

- **Hands-Free Voice Controls & Display Options:** Single-tapping the voice pill or amber button now activates listening immediately instead of opening the keyboard, press-and-hold reveals the text bar without popping the keyboard until you tap the input box, the mic automatically resumes after the AI finishes speaking, and new Settings toggles let you hide the AI card while speaking or hide the AI text display entirely.
- **Extension Isolation, Async Messaging & Rule Accuracy:** Per-extension isolated message buses, correlated async `sendMessage` request/reply channels (supporting both Promise and callback styles), `_locales` i18n placeholder loading, `importScripts()` shimming, `onInstalled`/`onStartup` lifecycle events, and a rebuilt MV3 `declarativeNetRequest` engine with dynamic rule support and initiator/resource-type matching.
- **End-to-End Security Hardening:** Replaced global browsing-tab JS bridge exposure with origin-scoped store and narrow messaging listeners, confined extension file loading to each extension's directory with `web_accessible_resources` enforcement, locked the local AI server to loopback with mandatory Keystore-backed token verification, enforced modern TLS and signing-certificate matching in the updater, and tightened backups, FileProvider scopes, DNS caching, and document export handling.
- **6 New Help Center Guides (62 Total):** Added dedicated documentation for voice controls, extension isolation & messaging, extension sandbox & permissions, local AI server security, verified updates & TLS policy, and the GeckoView roadmap.

## Added

- **Voice Display Toggles (`SettingsActivity`, `ChromePrefs`, `CometVoiceController`):**
  - **Hide AI card when speaking** (off by default — card stays visible while listening/speaking unless enabled).
  - **Hide AI text display entirely** (off by default).
- **Per-Extension Messaging & Lifecycle (`ExtensionEngine.kt`, `ExtensionBackgroundHost.kt`):**
  - Isolated per-extension message buses and pending-reply tables (`reqId` correlation with 10s timeout).
  - `_locales` i18n message loading with `$1` / `$NAME$` placeholder substitution.
  - `importScripts()` shim and `onInstalled` / `onStartup` background dispatch, plus `tabsProvider` and `onUpdated` events.
  - Dynamic `declarativeNetRequest` API (`getDynamicRules` / `updateDynamicRules`).
- **6 New Help Center Guides (`62 Guides`):**
  - `voice-controls-and-display.html`
  - `extension-isolation-and-messaging.html`
  - `extension-sandbox-and-permissions.html`
  - `local-ai-server-security.html`
  - `verified-updates-and-tls.html`
  - `geckoview-roadmap.html`

## Changed & Improved

- **Voice Interaction Flow:** Tapping the yellow stop/voice button or waveform pill turns voice listening on directly; long-pressing the pill or tapping the response card reveals the typing bar without auto-opening the keyboard; only tapping the text input opens the keyboard. Both `CometVoiceController` and `VoiceAgentDialog` pause briefly (`300ms`) after speech completes before re-arming the microphone.
- **Extension Rule Engine (`ExtensionRuleEngine.kt`):** Rebuilt with accurate `urlFilter` matching (`||`, `|`, `^`, `*`), length-guarded `regexFilter`, `resourceTypes` / `excludedResourceTypes`, `initiatorDomains` / `excludedInitiatorDomains`, priority ordering, and bounded file/rule limits.
- **Background Host Memory Management:** Added an LRU cap (`MAX_BG_HOSTS = 8`) and `onTrimMemory` cleanup for headless background WebViews.
- **Non-Blocking Secure DNS (`SecureDnsResolver.kt`):** Added a thread-safe 5-minute TTL cache with asynchronous background warming so page navigation never stalls on DNS lookups.
- **Store & External Actions Confirmation:** External `EXTRA_INSTALL_ID` and `ACTION_DOWNLOAD_URL` / `steroids://download` requests now show explicit confirmation dialogs before installing or downloading.

## Fixed

- Fixed the `routeRuntimeMessage` argument mismatch and missing async reply correlation that prevented extension popups and content scripts from receiving background responses.
- Fixed unintercepted `cos-ext-*.local` asset requests in browsing tabs.
- Fixed extension removal leaving orphaned sanitized storage entries behind.
- Fixed YouTube automatic trailing-dot URL rewriting (kept clean recovery stripping for existing dot URLs).
- Fixed temporary PDF/DOCX exports being written directly to the root cache directory.
- Fixed non-thread-safe Secure DNS cache access and blocking lookup paths.

## Security & Privacy

- Removed unrestricted `CosExtBridge` exposure from untrusted browsing tabs; replaced with `WebViewCompat.addWebMessageListener` scoped to official store origins (`CosStoreBridge`) and a narrow, validated content-script message channel (`CosExtMsgBridge`).
- Added canonical path containment (`resolveSafeExtensionFile`) across extension script/CSS loaders, rule files, icons, and popups, plus `web_accessible_resources` checks for MV2 and MV3 web requests.
- Hardened extension background fetches with modern TLS enforcement, redirect-loop guards, and blocking of loopback, LAN, link-local, and unspecified destination addresses.
- Locked `LocalOpenAiServer` to loopback-only addresses, required a Keystore-backed Bearer token compared in constant time, removed wildcard CORS headers, and added `X-Content-Type-Options: nosniff` and `Cache-Control: no-store`.
- Hardened `ChromeUpdater` with modern TLS, pinned release hosts, fail-closed SHA-256 verification, and installed-app signing certificate matching before handing APKs to the package installer.
- Disabled cleartext traffic by default (`network_security_config.xml`, `AndroidManifest.xml`) with loopback-only exceptions, locked WebView mixed content to `MIXED_CONTENT_NEVER_ALLOW`, narrowed `FileProvider` paths, bounded `DocxCodec` and CRX/ZIP archive unpacking, and excluded sensitive preference files from cloud backups and device transfers.

## Assets

- `ChromeOnSteroids-v0.11-github.apk` — Signed universal Android APK (Android 6.0+ / API 23+)
- `ChromeOnSteroids-v0.11.source-code.zip` — Source archive matching the release tag
- `SHA256SUMS.txt` — SHA-256 verification checksums

## Verification

```bash
sha256sum -c SHA256SUMS.txt --ignore-missing
```

**Full Changelog**: https://github.com/frosty-sys/CHROMEonSTEROIDS/compare/v0.10...v0.11
