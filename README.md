# Pubky Core Mobile SDK

The Pubky Core Mobile SDK provides native bindings for iOS and Android platforms to interact with Pubky. This SDK allows you to perform operations like publishing content, retrieving data and managing authentication.

## String Contracts

These output formats are intentional and relied upon by downstream consumers
(react-native-pubky, Pubky Ring, Bitkit). Do not change them without
coordinating a migration across those apps.

- **Public keys are always bare z-base32** (52 chars, no prefix) in every
  output: `public_key` fields, the session `pubky` field, `get_homeserver`,
  and the `publish`/`publish_https` return values. The underlying
  `pubky` crate (0.16 and later) renders `PublicKey::to_string()` as
  `pubky<z32>`, so all output sites must use `.z32()` instead — pubky's own
  storage URL parser rejects `pubky://pubky<z32>/...`, and downstream apps
  build `pubky://<key>/...` URLs from these values. Inputs accept either form.
- **`uri` fields** use the pkarr URI form `pk:<z32>`.
- **Response vectors** are `[error, data]` where `error` is the string
  `"true"` or `"false"`.
- **`parse_auth_url`** returns `relay`, `capabilities`, and `kind`
  (`"signin"`, `"signup"`, `"signin_grant"`, `"signup_grant"`, or
  `"parent_grant"`; legacy `pubkyauth:///?...` URLs are `"signin"`). Links
  that use a shared relay secret include `secret`. Signup links can include
  `homeserver` (bare z32) and `signup_token`. Grant links include
  `client_id`, `client_public_key` (bare z32), and `approval_format`, and
  signed approval links include `ephemeral_public_key`. A `signin_grant` link
  with `spk` includes the account's bare z32 key as `expected_signer`. `parse_deep_link`
  returns the same fields plus `scheme` and `url`. See
  [Parent and child grants](#parent-and-child-grants) for the
  `parent_grant` fields.
- **Authentication uses grants.** Grant auth is exposed through
  `sign_up_grant`, `sign_in_grant`, `start_grant_auth_flow`, and
  `await_grant_auth_approval`; these return `grant_secret` in session JSON.
  The unqualified `sign_up`, `sign_in`, `start_auth_flow`, and
  `await_auth_approval` names are Grant aliases for downstream migration.
- **Signer approval can be narrowed.** `auth` approves every capability in an
  auth request, while `auth_with_capabilities` accepts the user-approved
  comma-separated `scope:actions` subset. A parent grant requires at least
  one capability and accepts up to 4096 bytes in the comma-separated list.
  Other auth requests can approve an empty set.
- **SDK 0.20 storage paths and list cursors use plain names.** When upgrading
  from 0.16, percent-decode the path portion of saved list entries and cursors
  once. Pass new paths and cursors through as received, including literal `%`
  characters. The SDK encodes the path for HTTP.
- **Cookie session creation was removed in SDK 0.20.** The bindings no longer
  expose `sign_up_cookie`, `sign_in_cookie`, `sign_in_cookie_blocking`,
  `start_cookie_auth_flow`, or `await_cookie_auth_approval`. Use the Grant
  entry points above. Parsing and signer approval of legacy auth links remain
  supported, as does restoring existing cookie sessions.
- **Session-token APIs accept either strategy.** `sign_out`,
  `revalidate_session`, `put_with_session`, and `delete_with_session` call
  `Pubky::restore_session`, so they accept a Grant `grant_secret` or a legacy
  cookie `session_secret`.
- **Many identities in one process.** A hosted client that signs many users in at once
  (loopky#214) uses the id-addressed grant flows instead of the process-wide slot:
  `start_grant_auth_flow_handle(capabilities, client_id, relay)` returns
  `{"flow_id", "authorization_url"}`; `poll_grant_auth_flow_handle(flow_id)` never blocks and
  answers `{"status": "pending"}`, `{"status": "expired"}` or `{"status": "approved", "session":
  {…}}`, where `session` is the same object `await_grant_auth_approval` returns (`grant_secret`
  included); `await_grant_auth_flow_handle(flow_id, timeout_secs)` blocks for at most
  `timeout_secs` and answers the same three shapes, a timeout being `pending` with the flow kept —
  its listener included, since dropping one can lose an approval the relay has already handed
  over; and `cancel_grant_auth_flow_handle(flow_id)` drops one. An approval is handed out
  **once** — the flow is removed with it, as it is on failure, cancellation and expiry — and so is
  `expired`: the next call for that id is told there is no such flow. A poll that overlaps
  another poll or an await on the same flow answers `pending` (there is nothing new to report;
  a second *await* is refused, since two blocking waiters do conflict). Pending flows are capped
  (64) and swept after a TTL (300s, the relay's hold) on every call, not only `start`;
  `configure_grant_auth_flows(max, ttl_secs)` changes both. The cap is one budget for the whole
  process, so a host serving many callers must rate-limit `start_grant_auth_flow_handle` per
  caller itself. The old slot-based functions are unchanged.
- **The session cache is an LRU with single-flight minting.** `*_with_session` calls reuse the
  imported session per secret; `configure_session_cache(capacity)` sets how many are kept
  (default 4, for a phone). Overflow evicts the least recently used session only. Two concurrent
  imports of the same secret — or two re-mints after the same `401` — perform one grant exchange
  and share it, so they cannot replace each other's bearer.
- **`revoke_own_grant(session_secret)` revokes a grant from its stored secret alone.** It
  signs the revocation proof with the secret's `PoP` key (`DELETE /auth/grant/session`), so it
  works after the last bearer expired and needs no root session; every session minted from the
  grant dies with it, and the cache forgets it. A grant that is already gone answers
  `Grant revoked` again, or on older homeservers the `Session rejected` marker; for an unlink both
  mean there is nothing left to do. `revoke_grant`
  (by id, root session) also evicts any cached session minted from that grant.
- **Grant management requires a root-capability session.** `list_grants`
  returns the account's active grants and `revoke_grant` revokes a grant by
  id, invalidating all sessions minted from it. Each listed grant has a
  `kind` (`direct`, `parent`, or `child`), and a child has the `parent_id` of
  its parent. Revoking a parent also revokes its children.
- **Every request has a deadline, and every body read has a ceiling.** The client is built with
  a 300s request timeout and a 120s read timeout (pubky's own default is none), so a homeserver
  that accepts the connection and never answers cannot park the calling thread for good;
  `configure_client` overrides both. `get`, `get_bytes`, `public_get_bytes` and
  `session_get_bytes` refuse a body over 50 MiB — on its `Content-Length` before a byte is read,
  or while reading one that declares nothing — and `configure_max_body_bytes(max_bytes)` sets
  the limit (returning the one in force; `0` only reads it). The homeserver is whatever the
  resolved pubky names, so neither number is something a consumer should leave to that host.
- **Typed APIs use native errors.** Existing string-vector functions keep the
  `[error, data]` vector contract. The additive storage, event, lock, client
  configuration, blocking-signin, and advanced Grant-flow APIs return native
  `Result` values with `PubkyCoreError` variants instead.
  `PubkyCoreError.CredentialRefresh` reports a failed automatic Grant
  credential refresh. Its optional `status` is the refresh endpoint's HTTP
  status; it's absent when no response arrived, such as after a transport
  failure. Native code that switches exhaustively over `PubkyCoreError` must
  handle this case.
  `PubkyCoreError.Oversized` reports a response exceeding the SDK's byte limit,
  including credential refresh responses; `limit` is the maximum byte count
  and `details` identifies the response. Exhaustive error switches must also
  handle this case.

## Client bindings

The following Pubky client capabilities are available to generated Swift,
Kotlin, and Python bindings:

- Client configuration: request/read timeouts, connection pooling, bounded
  error bodies, user-agent suffixes, mainnet, and custom-host testnet.
- Storage: public and authenticated reads, public and private paths, raw bytes,
  existence checks, metadata, paginated listings, writes, and deletes.
- Authentication: Grant signin and signup flows, relay and callback
  configuration, save/restore, non-blocking polling, cancellation, blocking
  signin, session revalidation, Grant management, signed approvals, scoped
  encryption keys, and custom offline-verifiable proofs.
- Events: historical and live streams, multiple users, cursors, path filters,
  private authenticated streams, reverse order, limits, and cancellation.
- Locks: acquire, inspect, refresh, write, delete, and unlock.
- Account: storage used, disabled state, and effective and overridden quotas
  for a Grant session (`session_account`).
- Structured failures: transport errors with a cause (timeout, connection, TLS
  certificate rejection, upload body, decoding, invalid request), server status
  with the `Retry-After` wait, validation, JSON decoding, PKARR retryability,
  parsing, authentication expiry, build, binding-state, response size limits,
  and Grant credential refresh errors.

See [BINDING_PARITY.md](BINDING_PARITY.md) for the SDK-to-FFI mapping and the
small set of Rust-specific low-level primitives intentionally kept internal.

## Parent and child grants

A parent grant lets a trusted holder, such as Pubky Accounts, sign in
first-party apps with child grants without asking the user to approve each app.
`parse_auth_url` and `parse_deep_link` return `kind: "parent_grant"` with the
holder's app-chosen `client_id` (for example, `pubky-accounts`), `client_public_key`,
`ephemeral_public_key`, `relay`, and requested `capabilities`. Parent requests
omit `secret` and `approval_format`.

Before showing consent, call `grant_delegation_support` off the UI thread with
the user's public key. Continue on `supported`, prompt for a homeserver upgrade on `unsupported`,
and offer a retry on `unknown`. Pass the user's selection to
`auth_with_capabilities`. An approved `e` on a directory lets the holder
derive keys for every descendant. To withhold a file's key, remove `e` from
the file and every approved directory covering it. Revocation cannot erase
keys already delivered.

SDK 0.20.0 confirms delivery to the relay. The signer can first discover the
parent's ID through `list_grants` after a successful child exchange or
reconnect. Each child has a `parent_id`. Revoking a child blocks that app
under its parent until the parent app reconnects it. Revoking a parent
revokes all its children. `list_grants` collects one JSON array, with limits
of 1 MiB per page and 16 MiB total. On older homeservers the entire list
must fit in 1 MiB. If one grant or the combined list exceeds the applicable
limit, the call returns an error. The homeserver exposes individual pages
through the [grant-list HTTP endpoint](https://github.com/pubky/pubky-homeserver/blob/v0.20.0/docs/delegated-grants.md#list-grants).

```kotlin
// The user approved storage under /pub/ and /priv/ and declined encryption keys.
val approval = authWithCapabilities(requestUrl, secretKey, "/pub/:rw,/priv/:rw")

// In grant management, use the child or parent grant_id selected by the user.
val grants = listGrants(rootSessionSecret)
val removal = revokeGrant(rootSessionSecret, selectedGrantId)
```

## Building the SDK

Ship each native library with the generated bindings from the same build:
`PubkyCore.xcframework` with `pubkycore.swift`, the `jniLibs` with
`pubkycore.kt`, and `libpubkycore.dylib` with `pubkycore.py`.

The bindings are generated with UniFFI 0.29.5, whose native interface differs
from the UniFFI 0.25 releases before it. A wrapper and a library from opposite
sides of that change fail before any call reaches Rust: the Python module fails
to import, Kotlin throws `UniFFI contract version mismatch` on its first call,
and Swift fails to link against, or launch with, the mismatched library.

Builds on the same UniFFI version still load together, but UniFFI's startup
checks compare function signatures only, not the fields of error and record
types. A wrapper from an older build therefore loads against a newer library,
but it cannot decode a changed type. For example, an older wrapper reports a
binding error in place of a typed `Transport` or `Server` error from a newer
library.

`pubkycoreFFI.h` refuses to compile in a C or Objective-C file that also
includes a UniFFI header older than 0.26, whose `RustBuffer` has a different
layout. Headers from UniFFI 0.26 or newer can be combined with it.

The Kotlin bindings use `com.sun.jna.internal.Cleaner`, which older JNA releases
lack. They are tested with JNA 5.18.1 (`net.java.dev.jna:jna:5.18.1@aar` on
Android). JNA 5.6.0 cannot compile them.

### To build both iOS and Android bindings:
```
./build.sh all
```

### To build only iOS bindings:
```
./build.sh ios
```

### To build only Android bindings:
```
./build.sh android
```

The Android build is pinned to the NDK version in `.ndk-version` (currently
r29) and requires NDK r28 or newer. Install the pinned version with
`sdkmanager "ndk;$(cat .ndk-version)"`. NDK r28+ emits ELF `LOAD` segments
compatible with Android's 16 KB page size by default. After building all four
shipped ABIs, the build runs `scripts/verify_android_page_size.sh` and fails if
any 64-bit shared library has a `LOAD` alignment below `0x4000`.

To verify already-built Android bindings without rebuilding them:

```
ANDROID_NDK_HOME="$ANDROID_SDK_ROOT/ndk/$(cat .ndk-version)" \
  ./scripts/verify_android_page_size.sh
```

### To build only Python bindings:
```
./build.sh python
```

The generated Python package requires Python 3.8 or newer.

### To build the desktop cdylibs:
```
./build.sh desktop            # every row this host can produce
./build.sh desktop linux      # x86_64-unknown-linux-gnu
./build.sh desktop macos      # aarch64-apple-darwin, Apple Silicon only
```

These are for JVM consumers that load the crate through JNA, and they land under
`bindings/desktop/` in JNA's own resource layout so that `Native.load("pubkycore")` works from
inside a jar with no install step:

| Row | Artifact |
| --- | --- |
| Linux x86_64 | `linux-x86-64/libpubkycore.so` |
| macOS, Apple Silicon | `darwin-aarch64/libpubkycore.dylib` |

### Native libraries

The compiled libraries are not in git; the generated bindings and headers are. Take the libraries
from a [release](https://github.com/jvsena42/pubky-core-ffi-fork/releases), or build them with the
scripts above. `.github/workflows/bindings.yml` and `apple.yml` build every row on each pull request
and upload it as an artifact, which is how to get the Apple rows without a Mac
(`gh run download <run-id>`).

**A library only works with the bindings of its own source.** The generated bindings name each
function (`uniffi_pubkycore_fn_func_*`) and resolve it at load or at link, so a library from another
commit fails on a consumer's first call and nowhere earlier. `scripts/check_ffi_exports.py` compares
a library's exports with a binding's list. The Android, iOS and desktop scripts run it on what they
just produced, and the workflow also fails when the committed Kotlin or Swift is not what the source
generates. When a library comes from a release, take the binding from the same
release (the Kotlin one is in `android-jniLibs.zip`).

### Maven artifacts

Each `fork-v*` release from 0.20.2 on is also a set of Maven artifacts, so an app can depend on a
version instead of copying files. They hold the same library files as the release.

| Artifact (`io.github.jvsena42:`) | Contents |
| --- | --- |
| `pubky-core-ffi-kotlin` | The Kotlin binding, for Android and the desktop |
| `pubky-core-ffi-android` | AAR: the four Android libraries and the R8 rules |
| `pubky-core-ffi-linux-x86-64` | JAR: the Linux library, where JNA looks for it |
| `pubky-core-ffi-darwin-aarch64` | JAR: the macOS library. Published with the Apple files, which can be hours later |

Each library artifact depends on the binding of its own version. In `settings.gradle.kts`:

```kotlin
dependencyResolutionManagement {
    repositories {
        // Only this group comes from here, and nothing else can serve it.
        exclusiveContent {
            forRepository { maven("https://jvsena42.github.io/pubky-core-ffi-fork/maven/") }
            filter { includeGroup("io.github.jvsena42") }
        }
        google()
        mavenCentral()
    }
}
```

and in the module:

```kotlin
// Android
implementation("io.github.jvsena42:pubky-core-ffi-android:0.20.2")
implementation("net.java.dev.jna:jna:5.19.1@aar")

// Desktop JVM
implementation("io.github.jvsena42:pubky-core-ffi-linux-x86-64:0.20.2")
implementation("net.java.dev.jna:jna:5.19.1")
```

JNA is not a dependency of these artifacts, because Android needs its AAR and a desktop JVM its JAR.
An Android app also needs `rustls-platform-verifier` and one call to set it up: see `src/rustls_init.rs`.

**Pin the hashes.** A published version never changes, so an app can pin the files in
`gradle/verification-metadata.xml`. Take the hashes from the `maven.zip` and `maven-apple.zip` of the
release, not from what Gradle downloaded, after checking where they came from:

```shell
gh attestation verify maven.zip -R jvsena42/pubky-core-ffi-fork \
  --signer-workflow jvsena42/pubky-core-ffi-fork/.github/workflows/release.yml \
  --source-ref refs/tags/fork-v0.20.2 --deny-self-hosted-runners
```

`SHA256SUMS-libraries` lists the hash of each library inside the AAR and the Linux JAR. To keep the
Android ones unchanged in an APK, set `packaging { jniLibs.keepDebugSymbols += "**/libpubkycore.so" }`.

**iOS** cannot use Maven. Point a `binaryTarget` at the release's `ios.zip`; its checksum is the hash
in `SHA256SUMS-apple`. The target must be called `PubkyCore`, and `pubkycore.swift` from the same
release goes in the app or in the package:

```swift
.binaryTarget(
    name: "PubkyCore",
    url: "https://github.com/jvsena42/pubky-core-ffi-fork/releases/download/fork-v0.20.2/ios.zip",
    checksum: "<from SHA256SUMS-apple>"
)
```

`maven/` does the packaging and `maven/consumer` is a project that uses the result. To try a local
build in an app, copy the libraries to `maven/libs` (the layout is in `maven/build.gradle.kts`) and
publish the artifacts you have libraries for:

```shell
cd maven
./gradlew :kotlin:publishToMavenLocal :android:publishToMavenLocal -PffiVersion=0.0.0-local
```

After changing a plugin or a dependency there, update its pinned hashes by running the same tasks
with `--write-verification-metadata sha256`.

### Debug symbols and releases

**Android debug symbols.** `build_android.sh` strips the libraries it ships and keeps the debug half
in `bindings/android/symbols/`. A release carries it as `android-native-debug-symbols.zip`, which
Play Console accepts as it is. Symbols only fit the build they came from:
`scripts/check_android_symbols.sh <jniLibs> <symbols>` compares the build IDs.

**Releasing.** Push a `fork-vX.Y.Z` tag on `main`. `.github/workflows/release.yml` builds every row
again, publishes the archives with `SHA256SUMS`, and starts `pages.yml`, which rebuilds the Maven
repository from every release. The prefix keeps these tags apart from upstream's.
The Apple files join the release later, with `SHA256SUMS-apple`, because GitHub can take hours to find
a macOS runner. When it gives up, retry with `gh run rerun <run-id> --failed`; that publishes nothing
twice. GitHub allows 50 reruns within 30 days. After that the release stays without its Apple files,
and they need a new tag. If a rerun stops at a file whose upload broke off, delete that file with
`gh release delete-asset <tag> <file>` and rerun.

**Merging upstream.** Upstream commits its libraries, so never merge it directly, and never use
GitHub's "Sync fork" button. `scripts/sync_upstream.sh` fetches it without them:

```
scripts/sync_upstream.sh && git merge upstream-filtered/main
```

`scripts/verify_source_only.sh` fails when a library or a file over 1 MB is anywhere in the history.

CI builds the Linux row inside `rust:1-bullseye` rather than on the runner: a cdylib links against
its builder's glibc, and consumers (loopky's CLI container is `ubuntu:22.04`) need the floor at
2.34 or below. Check it with
`objdump -T bindings/desktop/linux-x86-64/libpubkycore.so | grep -oE 'GLIBC_[0-9.]+' | sort -Vu | tail -1`.

## Running tests

```
cargo test -- --test-threads=1
```

To check the generated bindings offline, without a homeserver:

```sh
# The Python package needs the library beside it. On a Mac, `./build.sh desktop macos` puts it there.
./build.sh desktop linux && cp bindings/desktop/linux-x86-64/libpubkycore.so bindings/python/pubkycore/
CC=clang bash tests/bindings/check_header_layouts.sh
python3 tests/bindings/test_python_patches.py
python3 tests/bindings/test_python_bindings.py bindings/python
kotlinc -cp "$JNA_JAR" -d /tmp/pubkycore-lifetime \
  bindings/android/pubkycore.kt tests/bindings/ObjectLifetime.kt
kotlin -cp "/tmp/pubkycore-lifetime:$JNA_JAR" ObjectLifetimeKt
```

To test the shipped Swift and Kotlin bindings on macOS, start the default
[SDK 0.20 local testnet](https://github.com/pubky/pubky-homeserver/tree/v0.20.0/pubky-testnet)
and run the following with Swift and Kotlin installed. Each run creates a
fresh local account to test approval, key scopes, listing and revocation.

```sh
JNA_JAR=/path/to/jna-5.18.1.jar bash tests/native/run.sh
```

## iOS Integration

### Installation
1. Add the XCFramework to your Xcode project:

   - Take PubkyCore.xcframework from `ios.zip` in a release, or build it (see
     [Native libraries](#native-libraries)); git holds only its headers
   - Drag it into your Xcode project
   - Ensure "Copy items if needed" is checked
   - Add the framework to your target


2. Copy the Swift bindings:

   - Add `pubkycore.swift` to your project, from the same `ios.zip` or from bindings/ios after a build

### Basic Usage
```swift
import PubkyCore

class PubkyManager {
    // Generate a new secret key
    func generateNewAccount() throws -> String {
        let result = try generateSecretKey()
        guard let jsonData = result[1].data(using: .utf8),
              let json = try? JSONSerialization.jsonObject(with: jsonData) as? [String: Any],
              let secretKey = json["secret_key"] as? String else {
            throw NSError(domain: "PubkyError", code: -1, userInfo: [NSLocalizedDescriptionKey: "Failed to parse response"])
        }
        return secretKey
    }
    
    // Get a signup token
    func getSignupToken(homeserverPubky: String, adminPassword: String) async throws -> String {
        let result = try getSignupToken(homeserverPubky: homeserverPubky, adminPassword: adminPassword)
        if result[0] == "true" {
            throw NSError(domain: "PubkyError", code: -1, userInfo: [NSLocalizedDescriptionKey: result[1]])
        }
        return result[1]
    }
    
    // Sign up with a homeserver (with optional signup token)
    func signUp(secretKey: String, homeserver: String, signupToken: String? = nil) async throws -> String {
        let result = try signUp(secretKey: secretKey, homeserver: homeserver, signupToken: signupToken)
        if result[0] == "true" {
            throw NSError(domain: "PubkyError", code: -1, userInfo: [NSLocalizedDescriptionKey: result[1]])
        }
        return result[1]
    }
    
    // Get the homeserver for a Pubky public key
    func getHomeserver(pubky: String) async throws -> String {
        let result = try getHomeserver(pubky: pubky)
        if result[0] == "true" {
            throw NSError(domain: "PubkyError", code: -1, userInfo: [NSLocalizedDescriptionKey: result[1]])
        }
        return result[1]
    }
    
    // Publish content
    func publishContent(recordName: String, content: String, secretKey: String) async throws -> String {
        let result = try publish(recordName: recordName, recordContent: content, secretKey: secretKey)
        if result[0] == "true" {
            throw NSError(domain: "PubkyError", code: -1, userInfo: [NSLocalizedDescriptionKey: result[1]])
        }
        return result[1]
    }
    
    // Retrieve content
    func getContent(url: String) async throws -> String {
        let result = try get(url: url)
        if result[0] == "true" {
            throw NSError(domain: "PubkyError", code: -1, userInfo: [NSLocalizedDescriptionKey: result[1]])
        }
        return result[1]
    }
}
```

### Example Implementation
```swift
class ViewController: UIViewController {
    let pubkyManager = PubkyManager()
    
    func setupAccount() async {
        do {
            // Generate new account
            let secretKey = try pubkyManager.generateNewAccount()
            
            // Sign up with homeserver
            let homeserver = "pubky://8pinxxgqs41n4aididenw5apqp1urfmzdztr8jt4abrkdn435ewo"
            
            // For servers requiring signup tokens
            // let adminPassword = "your-admin-password"
            // let signupToken = try await pubkyManager.getSignupToken(homeserverPubky: homeserver, adminPassword: adminPassword)
            // let publicKey = try await pubkyManager.signUp(secretKey: secretKey, homeserver: homeserver, signupToken: signupToken)
            
            // For servers without token requirements
            let publicKey = try await pubkyManager.signUp(secretKey: secretKey, homeserver: homeserver)
            
            // Publish content
            let content = "Hello, Pubky!"
            let recordName = "example.com"
            let publishResult = try await pubkyManager.publishContent(
                recordName: recordName,
                content: content,
                secretKey: secretKey
            )
            
            print("Published with public key: \(publishResult)")
            
            // Get homeserver for a public key
            let foundHomeserver = try await pubkyManager.getHomeserver(pubky: publishResult)
            print("Homeserver for this key: \(foundHomeserver)")
        } catch {
            print("Error: \(error.localizedDescription)")
        }
    }
}
```

## Android Integration

### Installation
The [Maven artifacts](#maven-artifacts) replace the first two steps.

1. Add the JNI libraries to your project:

   - Copy the contents of `jniLibs` from `android-jniLibs.zip` in a release, or from
     bindings/android after a build (see [Native libraries](#native-libraries)), to your project's app/src/main/jniLibs directory


2. Add the Kotlin bindings:

   - Copy `pubkycore.kt` to your project's source directory, from the same `android-jniLibs.zip` or
     from bindings/android after a build

3. Add JNA 5.18.1 or a compatible newer release:

   - `implementation("net.java.dev.jna:jna:5.18.1@aar")`

### Basic Usage
```kotlin
class PubkyManager {
    init {
        // Initialize the library
        System.loadLibrary("pubkycore")
    }
    
    fun generateNewAccount(): String {
        val result = generateSecretKey()
        if (result[0] == "true") {
            throw Exception(result[1])
        }
        val json = JSONObject(result[1])
        return json.getString("secret_key")
    }
    
    suspend fun getSignupToken(homeserverPubky: String, adminPassword: String): String {
        val result = getSignupToken(homeserverPubky, adminPassword)
        if (result[0] == "true") {
            throw Exception(result[1])
        }
        return result[1]
    }
    
    suspend fun signUp(secretKey: String, homeserver: String, signupToken: String? = null): String {
        val result = signUp(secretKey, homeserver, signupToken)
        if (result[0] == "true") {
            throw Exception(result[1])
        }
        return result[1]
    }
    
    suspend fun getHomeserver(pubky: String): String {
        val result = getHomeserver(pubky)
        if (result[0] == "true") {
            throw Exception(result[1])
        }
        return result[1]
    }
    
    suspend fun publishContent(recordName: String, content: String, secretKey: String): String {
        val result = publish(recordName, content, secretKey)
        if (result[0] == "true") {
            throw Exception(result[1])
        }
        return result[1]
    }
    
    suspend fun getContent(url: String): String {
        val result = get(url)
        if (result[0] == "true") {
            throw Exception(result[1])
        }
        return result[1]
    }
}
```

### Example Implementation
```kotlin   
class MainActivity : AppCompatActivity() {
    private val pubkyManager = PubkyManager()
    
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)
        
        lifecycleScope.launch {
            try {
                // Generate new account
                val secretKey = pubkyManager.generateNewAccount()
                
                // Sign up with homeserver
                val homeserver = "pubky://8pinxxgqs41n4aididenw5apqp1urfmzdztr8jt4abrkdn435ewo"
                
                // For servers requiring signup tokens
                // val adminPassword = "your-admin-password"
                // val signupToken = pubkyManager.getSignupToken(homeserver, adminPassword)
                // val publicKey = pubkyManager.signUp(secretKey, homeserver, signupToken)
                
                // For servers without token requirements
                val publicKey = pubkyManager.signUp(secretKey, homeserver)
                
                // Publish content
                val content = "Hello, Pubky!"
                val recordName = "example.com"
                val publishResult = pubkyManager.publishContent(
                    recordName = recordName,
                    content = content,
                    secretKey = secretKey
                )
                
                Log.d("Pubky", "Published with public key: $publishResult")
                
                // Get homeserver for a public key
                val foundHomeserver = pubkyManager.getHomeserver(publishResult)
                Log.d("Pubky", "Homeserver for this key: $foundHomeserver")
            } catch (e: Exception) {
                Log.e("Pubky", "Error: ${e.message}")
            }
        }
    }
}
```

## Advanced Features

### Working with HTTPS Records

```swift
// iOS
func publishHttps(recordName: String, target: String, secretKey: String) async throws -> String {
    let result = try publishHttps(recordName: recordName, target: target, secretKey: secretKey)
    if result[0] == "true" {
        throw NSError(domain: "PubkyError", code: -1, userInfo: [NSLocalizedDescriptionKey: result[1]])
    }
    return result[1]
}
```

```kotlin
// Android
suspend fun publishHttps(recordName: String, target: String, secretKey: String): String {
    val result = publishHttps(recordName, target, secretKey)
    if (result[0] == "true") {
        throw Exception(result[1])
    }
    return result[1]
}
```

### User Authentication with Signup Tokens

For servers that require authentication control:

```swift
// iOS
// 1. Admin generates a signup token
func getServerSignupToken(homeserverPubky: String, adminPassword: String) async throws -> String {
    let result = try getSignupToken(homeserverPubky: homeserverPubky, adminPassword: adminPassword)
    if result[0] == "true" {
        throw NSError(domain: "PubkyError", code: -1, userInfo: [NSLocalizedDescriptionKey: result[1]])
    }
    return result[1]
}

// 2. User signs up with the token
func signUpWithToken(secretKey: String, homeserver: String, token: String) async throws -> String {
    let result = try signUp(secretKey: secretKey, homeserver: homeserver, signupToken: token)
    if result[0] == "true" {
        throw NSError(domain: "PubkyError", code: -1, userInfo: [NSLocalizedDescriptionKey: result[1]])
    }
    return result[1]
}
```

```kotlin
// Android
// 1. Admin generates a signup token
suspend fun getServerSignupToken(homeserverPubky: String, adminPassword: String): String {
    val result = getSignupToken(homeserverPubky, adminPassword)
    if (result[0] == "true") {
        throw Exception(result[1])
    }
    return result[1]
}

// 2. User signs up with the token
suspend fun signUpWithToken(secretKey: String, homeserver: String, token: String): String {
    val result = signUp(secretKey, homeserver, token)
    if (result[0] == "true") {
        throw Exception(result[1])
    }
    return result[1]
}
```

### Getting and Using Homeserver Information

You can retrieve the homeserver information for a Pubky:

```swift
// iOS
func findHomeserver(pubkyKey: String) async throws -> String {
    let result = try getHomeserver(pubky: pubkyKey)
    if result[0] == "true" {
        throw NSError(domain: "PubkyError", code: -1, userInfo: [NSLocalizedDescriptionKey: result[1]])
    }
    return result[1]
}

// Usage example
func checkAndReconnect(pubkyKey: String) async {
    do {
        let homeserver = try await findHomeserver(pubkyKey: pubkyKey)
        print("Found homeserver: \(homeserver)")
    } catch {
        print("Failed to find homeserver: \(error.localizedDescription)")
    }
}
```

```kotlin
// Android
suspend fun findHomeserver(pubkyKey: String): String {
    val result = getHomeserver(pubkyKey)
    if (result[0] == "true") {
        throw Exception(result[1])
    }
    return result[1]
}

// Usage example
suspend fun checkAndReconnect(pubkyKey: String) {
    try {
        val homeserver = findHomeserver(pubkyKey)
        Log.d("Pubky", "Found homeserver: $homeserver")
    } catch (e: Exception) {
        Log.e("Pubky", "Failed to find homeserver: ${e.message}")
    }
}
```

### Recovery File Management
```swift
// iOS
func createRecoveryFile(secretKey: String, passphrase: String) throws -> String {
    let result = try createRecoveryFile(secretKey: secretKey, passphrase: passphrase)
    if result[0] == "true" {
        throw NSError(domain: "PubkyError", code: -1, userInfo: [NSLocalizedDescriptionKey: result[1]])
    }
    return result[1]
}
```

```kotlin
// Android
fun createRecoveryFile(secretKey: String, passphrase: String): String {
    val result = createRecoveryFile(secretKey, passphrase)
    if (result[0] == "true") {
        throw Exception(result[1])
    }
    return result[1]
}
```

## Error Handling

String-vector methods return `["false", data]` on success and `["true", message]`
on failure. Typed methods such as `grant_delegation_support` throw a
`PubkyCoreError` on failure.

## Network Configuration

You can switch between default and testnet:
```swift
// iOS
try switchNetwork(useTestnet: true) // For testnet
try switchNetwork(useTestnet: false) // For default
```

```kotlin
// Android
switchNetwork(true) // For testnet
switchNetwork(false) // For default
```
