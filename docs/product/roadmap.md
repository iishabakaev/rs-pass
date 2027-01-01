# Roadmap

Open implementation work for rs-pass. Use the [feature reference](features.md) for current behavior. Keep physical-device, native browser/OS, real-runner and deployed-service checks deferred until explicitly requested. Publication and verification steps live in the [release checklist](../tech/release-validation.md).

## Release and licensing

- [ ] Enable automatic passkey upgrades and app-to-app credential exchange in Android release builds once redistribution rights for the four Google Play services libraries are confirmed for Google Play and direct APKs, or a compatible transport is available. Both flows are implemented in the opt-in debug build. [Mobile licensing](../tech/licensing.md#dependencies) · [Android provider events](../tech/mobile.md#android-conditional-passkey-creation)
