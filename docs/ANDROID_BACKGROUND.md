# Receiving while the app is closed (Android)

**Status: not implemented.** This note records what is and is not covered, and what a
follow-up needs. Nothing in it could be tested from this repository: the generated Android
project (`src-tauri/gen/android`) is not checked in, and no device was available.

## What works today

* The **relay mailbox** keeps encrypted messages for you while you are away (see the README).
  They are collected as soon as the app runs and connects to a relay, then every 3 minutes.
* While the app is open, or Android keeps its process alive, messages arrive normally.

## What does not

Android stops a backgrounded app's network activity within minutes. Messages left in the
mailbox therefore wait until you open the app. Three separate things would improve that:

1. **Foreground service** (keeps the process, and the libp2p connection, alive). Needs a Kotlin
   `Service` with a persistent notification, declared in `AndroidManifest.xml` with the
   `FOREGROUND_SERVICE` and `FOREGROUND_SERVICE_DATA_SYNC` permissions (Android 14+), and a
   Tauri mobile plugin to start and stop it from the settings screen. Costs battery and shows a
   permanent notification; it should be opt-in.
2. **Multicast lock** (`WifiManager.MulticastLock`) so mDNS discovery works on Wi-Fi. Without it
   the multicast socket may fail or stay silent (the app then simply runs without LAN
   discovery). Needs the `CHANGE_WIFI_MULTICAST_STATE` permission.
3. **Push wake-up** (FCM or UnifiedPush) so a device that is asleep is told "something is
   waiting" and collects from the mailbox. This needs a push server, which the project
   deliberately avoids: FCM involves Google, UnifiedPush a distributor of your choice. A relay
   could send an *empty* wake-up (no content, no sender) to a token the app registered, which
   keeps the privacy model, but it is a separate project: token storage in the relay, a push
   gateway, and consent in the UI.

Until then the honest expectation is: messages sent while you are away arrive when you next
open the app, provided both of you use a relay with the mailbox on.
