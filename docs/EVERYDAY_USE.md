# Everyday Keyless use

## Windows

Open **Start-Keyless.cmd** to start the local services. Sign in at
http://localhost:4000 using the registered Chrome profile. Choose **Your phones
and recovery** to see trusted/blocked phones and recovery status. Phone details
require a current trusted session. The page does not return public keys,
recovery verifiers, or recovery secrets, and refreshes while visible.

To change recovery or block a lost phone, stop the Windows launcher with Ctrl+C
and open **Manage-Keyless.cmd**. Choose the phone number and action. It starts
the existing authenticated ceremony without requiring you to type a command.
It does not stop processes, reset identities, or silently approve actions.
Keep the recovery code private and follow the browser and terminal prompts.
Open Start-Keyless.cmd again afterward.

This is a guided local menu, not a terminal-free installer. Phone responses
still need to be transferred to the browser. Lost-phone actions remain possible
through the local menu even when there is no usable website session.

## Install a self-contained build on your own iPhone

On the Mac, sync the repository and connect/unlock the same iPhone. Keep the
existing app installed. Use the same Apple signing team and app identifier as
the existing installation. The helper preserves the configured identifier
`com.mustafa.keyless.localtest`; changing the team or deleting the app can affect
access to its stored identity.

```bash
cd ~/keyless
git pull --ff-only origin main
node mobile/scripts/build-iphone.cjs --check
bash Build-Keyless-iPhone.command
```

Xcode and its command-line tools must be installed, and device signing must be
configured. Select the connected iPhone when prompted. The helper invokes the
installed Expo CLI with `run:ios --configuration Release --device --no-bundler`,
using the PC address from `mobile/.env.local`. It does not uninstall the app,
change the bundle ID, clear SecureStore or regenerate phone keys.

Expo supports local [Release builds](https://docs.expo.dev/more/expo-cli/#compiling-for-production).
This local build is for the owner's device; it does not publish to TestFlight
or the App Store. Apple signing/provisioning restrictions still apply.

After installation, stop the Mac development server, reopen Keyless, compare
the phone identity with the existing credential, and sign in from Windows.
Then close and reopen the app once more with the Mac development server still
stopped. On 2026-09-19, the owner reported that the installed app opened and approved sign-in with the Mac development server stopped. Keep Windows services running and both devices on the local
network. The bundled PC address requires rebuilding if that address changes.

## Release status

Live recovery setup and ordinary sign-in were reported successful by the owner.
Replacement on a second physical phone has not been tested. Recovery and
revocation protections apply to the Web Demo on this computer, not unrelated
applications. A recovery code shared outside private storage should be rotated;
the owner has chosen to retain the current one.

Before a public release: independently review the authentication and recovery
design, protect against restoration of old trust/recovery backups, complete
two-device replacement/pairing tests, and complete installation/usability tests.
No public release, external audit or rollback protection is claimed here.

## Review checkpoint ? 2026-09-22

The local mobile navigation and SQLite rollback tests were restored to the tested repository versions at the owner?s request. Recovery-store updates now refuse oversized serialized files before committing, and reject malformed, duplicate or conflicting revocation records. This does not prevent restoring a complete old trust file: rollback resistance still needs an independent protected state anchor and a crash-recovery design. The read-only phone manager and local menu do not replace independent security review.
