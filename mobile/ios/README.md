# iOS

**Status: source-complete, not buildable from this repository.** The Swift
sources and configuration for all three targets are here, but the Xcode project
(`Runner.xcodeproj`) and its wiring are not, so there is nothing to open on a Mac
yet. This file records what exists and exactly what remains.

## What is in this tree

| Path | Purpose |
|---|---|
| `Runner/AppDelegate.swift` | Host app delegate. Registers the `ph.safelink.app/shared` App Group bridge the Dart layer calls. |
| `Runner/Info.plist` | Bundle metadata, camera usage string, the `safelinkph` URL scheme, and the App Group declaration. |
| `Runner/Runner.entitlements` | App Group capability (`group.ph.safelink.app`). |
| `ShareExtension/ShareViewController.swift` | Receives shared text/URLs, extracts the first http(s) URL, writes **only the URL** to the App Group, then opens the app. |
| `ShareExtension/Info.plist`, `ShareExtension.entitlements` | Share Extension activation rule and App Group. |
| `MessageFilterExtension/MessageFilterExtension.swift` | Offline SMS filter for unknown senders. No network, no Dart engine — deliberately narrow. |

The Dart side of the App Group hand-off already exists and is what
`AppDelegate.swift` serves: `lib/platform/deep_link_handler.dart` calls the
`ph.safelink.app/shared` channel's `getSharedUrl` method.

## What is missing

1. The Xcode project itself (`Runner.xcodeproj`) and workspace.
2. `Base.lproj/Main.storyboard` and `LaunchScreen.storyboard`.
3. `Assets.xcassets` (app icon, launch image).
4. Target membership: the files above are not referenced by any target yet.

## Assembling it on a Mac

1. Create an iOS app with `flutter create --platforms=ios .` in `mobile/`, then
   replace the generated `Runner/AppDelegate.swift` with the one here (the
   template's delegate does not register the App Group bridge).
2. Add the Share Extension (`com.apple.share-services`) and Message Filter
   Extension (`com.apple.identitylookup.message-filter`) targets, pointing at
   the `ShareExtension/` and `MessageFilterExtension/` folders.
3. For the Runner and Share Extension targets, set **Signing & Capabilities →
   App Groups → `group.ph.safelink.app`**, and set
   `CODE_SIGN_ENTITLEMENTS` to the matching `.entitlements` file.
4. Confirm the bundle identifier is `ph.safelink.app` and that the Share
   Extension's `NSExtensionPrincipalClass` matches `$(PRODUCT_MODULE_NAME).ShareViewController`.

## Privacy invariants (do not regress)

- Only the extracted URL is written to the App Group. The message body is never
  stored or transmitted.
- The Message Filter Extension performs **no network I/O**; it is an offline
  keyword/domain filter and defers (`.filter`) when unsure.
- The app sends the normalized URL (and short on-device urgency fragments) to the
  backend only when cloud escalation is enabled — see `docs/PRIVACY.md`.
