# Helper stderr samples

Each file is what `ssh-sk-helper` wrote to stderr in one situation. `skHelper.test.ts` reads them.

The helper ends its lines with CR LF. The files have LF so that Git leaves them alone on every system, and the test puts the CR back.

## Recorded

These came out of `ssh-sk-helper` from OpenSSH 10.2p1 on Ubuntu. Each run got one sign request that asks for the log on stderr at level debug1, which is what Tabby sends. The keys were the ones in `../keys`.

No hardware was involved. The providers were software:

- `sk-dummy.so`, the software token of OpenSSH's regression tests
- `sk-lab.so`, a provider written for the lab work behind this feature. It fails the way it is told to
- for the built-in provider (`internal`), a stand-in for libfido2 that reports one token and gives the error it is told to give

The paths of the lab directory were shortened to `./` and `/lab`. Nothing else was changed.

| File | Made with | The helper's answer |
|---|---|---|
| `signed.txt` | `sk-dummy.so` | a signature |
| `signed-with-provider-noise.txt` | `sk-lab.so`, which writes a line of its own to stderr | a signature |
| `no-token.txt` | `internal` with the real libfido2, on a machine with no security key | error 60 |
| `key-on-no-token.txt` | `internal`, one token that does not hold the key | error 60 |
| `busy.txt` | `internal`, one token that another helper holds open, the way macOS does it | error 60 |
| `pin-required.txt` | `internal`, a token that wants its PIN for every signature, no PIN sent | error 43 |
| `pin-required-verify-key.txt` | `internal`, a key made with `verify-required`, no PIN sent | error 43 |
| `pin-invalid.txt` | `internal`, the same key, a wrong PIN sent | error 43 |
| `operation-denied.txt` | `internal`, the token answers `FIDO_ERR_OPERATION_DENIED`, no PIN sent | error 43 |
| `operation-denied-with-pin.txt` | the same, a PIN sent | error 43 |
| `unsupported-option.txt` | `internal`, `FIDO_ERR_UNSUPPORTED_OPTION` | error 59 |
| `pin-blocked.txt` | `internal`, `FIDO_ERR_PIN_BLOCKED`, a PIN sent | error 4 |
| `pin-auth-blocked.txt` | `internal`, `FIDO_ERR_PIN_AUTH_BLOCKED`, a PIN sent | error 4 |
| `pin-not-set.txt` | `internal`, `FIDO_ERR_PIN_NOT_SET` | error 4 |
| `user-action-timeout.txt` | `internal`, `FIDO_ERR_USER_ACTION_TIMEOUT` | error 4 |
| `action-timeout.txt` | `internal`, `FIDO_ERR_ACTION_TIMEOUT` | error 4 |
| `no-credentials.txt` | `internal`, `FIDO_ERR_NO_CREDENTIALS` from the token that was picked | error 4 |
| `provider-error.txt` | `sk-lab.so` answers -1 | error 4 |
| `provider-bad-permissions.txt` | `sk-lab.so` answers -5 | error 44 |
| `no-internal-provider.txt` | `internal`, with a helper built without the built-in provider | error 4 |
| `provider-missing.txt` | a provider path that does not exist | error 4 |
| `provider-not-a-provider.txt` | a provider file that is no provider library | error 4 |
| `provider-dlopen-failed.txt` | a provider file that names `sk_api_version` and cannot be loaded | no reply, exit status 255 |
| `provider-dlopen-not-found.txt` | `sk-lab.so` as a bare name, from its own directory | no reply, exit status 255 |
| `provider-crashed.txt` | `sk-lab.so` dies of a segmentation fault while signing | no reply, killed by SIGSEGV |
| `provider-exit3.txt` | `sk-lab.so` exits with status 3 while signing | no reply, exit status 3 |
| `request-refused.txt` | a request with one byte too many | no reply, exit status 255 |

## Written by hand

There was no machine to record these on. They follow the format of the program that prints them.

| File | What it stands for | The helper's answer |
|---|---|---|
| `loader-missing-library.txt` | Linux: the dynamic loader finds no libfido2 | no reply, exit status 127 |
| `loader-dyld.txt` | macOS: dyld finds no libfido2, as after a Homebrew upgrade that left OpenSSH behind | no reply, killed by SIGABRT |
| `provider-wrong-architecture.txt` | macOS: an Intel helper is given an Apple silicon provider library | no reply, exit status 255 |
