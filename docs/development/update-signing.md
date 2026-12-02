[Documentation Home](../README.md) > [Development](README.md) > **Update signing**

# Application update signing

The About page checks the official Shellumi GitHub release list, matches OS/architecture and semantic version, and can stage an authenticated package when the build contains a pinned signing key. It supports persistent Stable/Preview channels, opt-in startup discovery, and re-verification of staged packages before opening their containing folder. On Windows, an explicitly enabled experimental portable adapter can install a signed ZIP side-by-side and launch the new application after the original process exits. It does not replace the old installation or modify shortcuts. macOS and Linux retain manual package handoff.

## Provision the release key

Generate a dedicated Ed25519 key on a trusted offline machine. Keep an encrypted, access-controlled backup; never commit the private key or use a key fetched from the update server as a trust anchor.

```bash
umask 077
openssl genpkey -algorithm ED25519 -out shellumi-update-signing.pem
openssl pkey -in shellumi-update-signing.pem -pubout -outform DER | tail -c 32 | xxd -p -c 32
```

Set the repository Actions variable `SHELLUMI_UPDATE_PUBLIC_KEY_HEX` to the 64 hex characters. Set the Actions secret `SHELLUMI_UPDATE_SIGNING_KEY_PEM` to the private PEM. The build jobs receive only the public key. The publish job validates the private key against it and emits a signed manifest for each supported installer or archive. If both are absent, releases remain manual-install only; if only one is configured, publication fails.

The manifest binds the semantic version, exact filename, byte length and SHA-256 digest. The updater verifies Ed25519 before downloading the package, limits downloads to the signed length and 512 MiB, checks the digest, and keeps only verified packages in a unique local staging directory. Incomplete or invalid packages are removed. Signed manifest and signature sidecars are retained alongside the package; the app re-verifies them before opening the staging folder. A staged path is not a trusted executable; later installation must reverify it before use.

The key cannot be changed through a runtime setting. A key rotation requires an explicitly trusted transition or manually installed build. Do not lose the old key or silently replace it.

## Experimental Windows portable installation

For a development build with a pinned public key, set `SHELLUMI_EXPERIMENTAL_PORTABLE_UPDATE=1` in the application's environment before launching normally (without custom database or setup arguments). Download a signed newer Windows ZIP in About, then select **Install after I quit**. Close all sessions and all Shellumi windows normally within ten minutes; the helper will never terminate the original process. It re-verifies a private staged copy, validates the archive listing and extracted files, and launches the new version from a fresh directory under the user's Shellumi data root in `installations`. The previous executable is preserved for manual rollback. The result is recorded in `updates/last-installation.txt`. Existing shortcuts still launch the old executable; do not treat this as an in-place or package-manager update.

Native acceptance is pending. Do not enable this experiment in official builds before testing archive safety, concurrent instances, startup, data migration, and recovery. No automated health confirmation, rollback after failed startup, shortcut switch or installer integration is claimed.

## Acceptance and remaining work

Use disposable signing keys and fixtures to test invalid manifests, wrong versions, altered packages, truncated/oversized downloads and no-clobber staging. Verify publication and packaged key embedding on each platform. Native acceptance, health-checked startup, automatic rollback, safe multi-process recovery, shortcut switching, and macOS/Linux installation remain release blockers. See the [roadmap](../project/roadmap.md).
