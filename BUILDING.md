# Building the Identity Agent

This repository builds the Identity Agent **core**: a Go program with the KERI
engine (`keri-go`) compiled in, which serves the Identity Agent's HTTP API. It
ships no app. You build the core for the machine it will run on, and build your
own app on top of it with the Dart client in `packages/agent_client` or any
HTTP client.

- [Build the core for a desktop or a server](#build-the-core-for-a-desktop-or-a-server)
- [Run it](#run-it)
- [Build the core for a phone](#build-the-core-for-a-phone)
- [Build an app on the core](#build-an-app-on-the-core)
- [The old reference app](#the-old-reference-app)

The commands to vet and test the core on every system it supports are in
[CONTRIBUTING.md](CONTRIBUTING.md).

## What you need

- **Go**, the release named in `identity-agent-core/go.mod`.
- **macOS only:** the Xcode command line tools (`swiftc`, `lipo`), for the Secure
  Enclave shim below.
- **Phones only:** `gomobile` (below), plus Xcode for iOS or the Android SDK and
  NDK for Android.
- **An app on the core:** Flutter, if you use `packages/agent_client`.

## Build the core for a desktop or a server

Every build runs in `identity-agent-core/` and produces one binary. Pick the
section for the system the binary will run on.

### macOS

The macOS core keeps its signing key, and wraps the root seed, in the Secure
Enclave (on Apple silicon and on Intel Macs with a T2). Only CryptoKit can
do that, and cgo cannot compile Swift, so a small Swift shim is built into a
static library first and the core links it. Without the shim, cgo and the
`sepblob` tag, the core still builds but cannot keep a key or wrap a seed, and
says so.

```bash
# From the repository root
bash scripts/build-sep-shim.sh "$PWD/identity-agent-core/build/sep"   # arm64 + x86_64 by default
SEP=$PWD/identity-agent-core/build/sep

cd identity-agent-core
export MACOSX_DEPLOYMENT_TARGET=12.0
for arch in arm64 amd64; do
  CGO_ENABLED=1 CGO_LDFLAGS="$(bash "$SEP/sep-ldflags.sh")" GOOS=darwin GOARCH=$arch \
    go build -tags sepblob -o bin/identity-agent-core-$arch .
done
lipo -create -output bin/identity-agent-core \
  bin/identity-agent-core-arm64 bin/identity-agent-core-amd64

# Asks the binary, not the build, whether the enclave signer made it in
bash "$SEP/sep-assert.sh" bin/identity-agent-core-arm64 bin/identity-agent-core-amd64
```

`MACOSX_DEPLOYMENT_TARGET` stops the linker stamping the binary with the macOS
release of the machine that built it.

### Windows

```powershell
cd identity-agent-core
$env:CGO_ENABLED = "0"; $env:GOOS = "windows"; $env:GOARCH = "amd64"
go build -o bin\identity-agent-core.exe .
```

From macOS or Linux: `CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -o bin/identity-agent-core.exe .`

### Linux server

```bash
cd identity-agent-core
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o bin/identity-agent-core .   # or GOARCH=arm64
```

A Linux desktop app is not currently supported. To build the sealed server image
an Identity Agent runs in on hardware somebody else owns, and to check its
measurement yourself, see [tools/sealed-image/README.md](tools/sealed-image/README.md).

### Development builds

Every build above is a production build unless you say otherwise. Add the
development mode to any of them with:

```bash
go build -ldflags "-X identity-agent-core/buildmode.rawMode=dev" ...
```

A development build trusts the development keys, reports itself as one on
`/api/health`, relaxes the gates that refuse a machine that cannot attest, and
accepts a measurement list that names development images, which a production build
refuses. It must never be given to a user. See
[ADR-043](docs/adr/043-developer-mode-roots-in-a-separate-trust-anchor.md).

Never link a program with `-X testing.testBinary=1`. That is how `go test`
marks its own binaries, and it switches on what only a test may use, such as
recording an identity a test made up. The core's program and the phone
library refuse to start when linked with it, and say so.

### The tunnel helper

Before it has an identity, an Identity Agent can be reached only through a
Cloudflare quick tunnel, which needs `cloudflared`. The core looks for it on the
`PATH`, beside its own executable, and in a `bin/` directory beside that. To
bundle a pinned, checksum-verified copy for macOS or Linux:

```bash
bash scripts/fetch-cloudflared.sh darwin universal <app>/bin/cloudflared   # or: linux amd64
```

The pinned release is in `scripts/cloudflared.version` and its checksums in
`scripts/cloudflared.sha256`. That file also lists
`cloudflared-windows-amd64.exe`, but nothing in this repository fetches it: a
Windows build downloads that file of the pinned release and checks it against
the listed checksum itself.

## Run it

```bash
cd identity-agent-core
go run .                 # or run a binary built above
curl http://127.0.0.1:$(cat data/.port)/api/health   # the port it took (5050 if that was free)
```

The core reads its configuration from the environment:

| Variable | Default | What it sets |
|---|---|---|
| `PORT` | `5050` | The port it listens on. If it is taken, the core takes the next free one. |
| `AGENT_DATA_DIR` | `./data` | Where the identity, its keys and its records are kept. |
| `IDENTITY_AGENT_DEVICE_KIND` | unset | The kind of device this core runs on, which decides where its root seed may come from: `persons-device` (a person's own device, which takes the seed their recovery words make and never makes one), `machine` (a machine that has, or waits for, an owner, which makes its own seed the first time it starts) or `front-end` (a front end for an Identity Agent kept elsewhere, which holds no seed and founds nothing). Left unset, a core that holds nothing is a front end only, and a core that already holds a root seed or an identity does not start and says the kind is missing. See `docs/key-management.md`. |
| `IA_RELAY_URL`, else `IA_DEV_RELAY_URL` | `http://127.0.0.1:8765` | The relay (a site's key registry in development) this agent uses. It is your own setting, so a call to exactly this address is allowed even when it is a local one. |
| `IA_ALLOW_LOCAL_SITES` | unset | Set to `1` only to test against sites, Ask links or invites that live on this machine or your network. Left unset, the agent refuses to call any private, loopback or link-local address that a site, a scanned code, a credential or a pasted OOBI supplies, other than the relay above and the address of a contact you added. |

## Build the core for a phone

On a phone the core runs inside the app's process. `gomobile` turns the
`mobilecore` package into a library the app links.

```bash
go install golang.org/x/mobile/cmd/gomobile@latest
go install golang.org/x/mobile/cmd/gobind@latest
gomobile init

cd identity-agent-core

# iOS: an XCFramework for devices and the Apple-silicon simulator
gomobile bind -target=ios/arm64,iossimulator/arm64 -o Mobilecore.xcframework ./mobilecore

# Android: an AAR (set ANDROID_HOME and ANDROID_NDK_HOME first)
gomobile bind -target=android/arm64 -androidapi 23 -o mobilecore.aar ./mobilecore
```

Add more Android targets (`android/arm`, `android/amd64`) to `-target` for older
devices or the emulator.

### Build the app's identity into an Android core

On Android the core holds the seed key's attestation to the app the key was
made for: its package name and the SHA-256 digests of the certificates it is
signed with. That identity is built into the core with two linker flags, not
read by the app at runtime, because the system answers a running app with that
app's own name and signer, so a repackaged copy would pass:

```bash
gomobile bind -target=android/arm64 -androidapi 23 -o mobilecore.aar \
  -ldflags "-X identity-agent-core/secureenclave.builtAppPackage=<package name> -X identity-agent-core/secureenclave.builtAppSignerDigests=<sha256 hex>[,<sha256 hex>...]" \
  ./mobilecore
```

- `builtAppPackage` is the app's package name.
- `builtAppSignerDigests` is the SHA-256 digest, in hex, of each certificate the
  app may be signed with, separated by commas and no spaces (colons inside a
  digest are ignored). List the old and the new certificate while a signing key
  is rotated. `apksigner verify --print-certs` prints the digest.

A production core built without them refuses the attestation, so the phone
cannot hold a root identity, and says how to set them. A development core
(`-X identity-agent-core/buildmode.rawMode=dev`, in the same `-ldflags`) built
without them accepts the app's runtime `DeclareAppIdentity(packageName,
signerDigests)` instead, and the seed file and the log say the identity was
declared at runtime. When the identity is built in, a runtime declaration is
ignored.

The app's native side starts the core through the library's exported functions
(`identity-agent-core/mobilecore/`). Everything it declares is read once, when
the server starts, so the order matters:

1. `DeclareLocalOwnerSecret(secret)` — a secret of at least 32 characters that
   only this app knows. Any app on a phone can reach `127.0.0.1`, so the core
   treats a request from the device as the owner's only when it carries this.
   Left undeclared, the core makes one up and nothing on the phone is the owner.
2. `DeclareRelays(privateRelay, publicRelay)` — the relays the identity is
   reached through, if your app has chosen any. Either may be empty.
3. `DeclareEntityType("individual" | "organization")` — what the app serves.
   An app that serves both declares nothing and lets the profile answer.
4. `DeclareHardwareKeyProtection(status, kind, reason, detail)` — optional:
   what the app found out about the phone's key hardware.
5. `StartServer(dataDir, port)` — starts the core of a phone that holds its
   person's own identity (a person's device). An app that is only a front end for
   an Identity Agent kept elsewhere calls
   `StartServerAs("front-end", dataDir, port)` instead: its core takes no root
   seed, holds no recovery words and founds nothing. `StartServerAs` takes
   `"persons-device"` or `"front-end"` and refuses anything else. `GetPort()`
   returns the port it actually took, which may be the next free one.

`StopServer()`, `IsRunning()` and `GetHealth()` are there once it runs.

## Build an app on the core

An app talks to the core over HTTP. The routes are registered in
`identity-agent-core/server/server.go` (`buildRouterOf`), all under `/api`.

For a Flutter app, `packages/agent_client` is the client for that API: the
services, configuration, models and signing an app needs, with no screens.
Depend on it from your app's `pubspec.yaml`, either by path from a checkout or
from git at a pinned commit:

```yaml
dependencies:
  agent_client:
    git:
      url: https://github.com/LF-Decentralized-Trust-labs/identity-bot
      path: packages/agent_client
      ref: <commit>
```

The places to start:

- `config/agent_config.dart` — where the core is. On desktop it is on
  `127.0.0.1` at the port the core wrote to the `.port` file in its data
  directory (5050 until that file appears); build with
  `--dart-define=CORE_URL=...` to point elsewhere.
- `services/core_service.dart` — `CoreService`, the client for the core's API.
- `services/backend_process_service.dart` — starts and watches the core on a
  desktop. It looks for the binary in `backend/` beside the app's executable, or
  in `Contents/Resources/backend/` inside a macOS `.app`.
- `services/mobile_core_service.dart` — starts the core on a phone through the
  platform channel `com.identityagent/mobilecore`. Your app's native side
  answers it with the `Mobilecore` library built above:
  - `startServer` receives `dataDir`, `port`, `localOwnerSecret` and, when set,
    `privateRelay` and `publicRelay`. Make the calls in the order listed under
    [Build the core for a phone](#build-the-core-for-a-phone), then return
    `{"port": GetPort()}`. The client proves the core holds the secret before it
    sends anything else.
  - `stopServer`, `isRunning`, `getHealth` and `getPort` call `StopServer`,
    `IsRunning`, `GetHealth` and `GetPort`.
  - `getDataDir` has no library function: answer with the directory your app
    passed to `StartServer`.

Run its tests with `flutter test` in `packages/agent_client`.
The packages are tested with the Flutter release `.fvmrc` names (`fvm` reads that
file), and `packages/agent_client/pubspec.lock` resolves under that release: move the
two together.

## The old reference app

This repository used to contain a Flutter app, `identity_agent_ui`. It was
removed on 2026-10-30 because it had fallen behind the core. The parent of the
commit that removed it is the last that contains it, for anyone who wants to
read it:

```bash
git switch --detach "$(git rev-list -n 1 HEAD -- identity_agent_ui)^"
```

It is outdated: do not expect it to build or to work against today's core.
