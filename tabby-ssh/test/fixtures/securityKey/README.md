# Security key test fixtures

No file here is a real key. Every key was generated for these tests and is authorised nowhere: no server, no hardware token and nobody's account knows any of them. A secret scanner will still flag the `-----BEGIN OPENSSH PRIVATE KEY-----` lines, because it cannot tell a test key from a real one.

Never put a real key in this directory, not even for a quick test. Files that other tests add here follow the same rule.

## What is here

| Path | Contents |
|---|---|
| `keys/` | Key files of FIDO security keys, both types (`sk-ecdsa-sha2-nistp256@openssh.com` and `sk-ssh-ed25519@openssh.com`), with their `.pub` files |
| `not-sk/` | Files that are not security key files: ordinary keys in the formats Tabby reads, and files that are damaged or are no key at all |
| `key-bytes.json` | What a correct reader gets out of each file in `keys/` |
| `frames.json` | SSH agent messages recorded in the lab between the SSH library, OpenSSH's tools and a software agent, as hex. Public keys and signatures of software keys made for the lab only, no private key and no secret |
| `helper-frames.json` | Sign requests and replies recorded from `ssh-sk-helper` 10.2p1 with OpenSSH's software token. Its `about` field has the details |
| `stderr/` | What the helper writes to stderr in each situation, 27 files recorded and 3 written by hand. See `stderr/README.md` |
| `fake-sk-helper.mjs` | A stand-in for the helper, for tests that need a real process. Its header says how to run it |

No hardware and no real key took part in any of the recordings.

The passphrase of every protected key is `lab-passphrase`. Every comment is `tabby-test-fixture`.

Git may turn the line ends of these files into CRLF in a checkout on Windows. The tests that compare bytes allow for that. `not-sk/random.bin` starts with a zero byte so that Git treats it as binary.

## The keys in `keys/`

A real security key file holds no private key, only a handle that the hardware turns into signatures. These files were made with `sk-dummy.so`, the software token of OpenSSH's own regression tests (`regress/misc/sk-dummy` in the OpenSSH sources). It needs no hardware, and its handle holds a private key that exists only in the file. That is one more reason to keep real keys out: a key file of this kind can be used by whoever has it.

They were made with `ssh-keygen` from OpenSSH 10.2p1, with an empty environment and a temporary home directory. `$DUMMY` is the path of `sk-dummy.so`.

```sh
ssh-keygen -t ecdsa-sk   -w $DUMMY -N ''             -C tabby-test-fixture -f id_ecdsa_sk
ssh-keygen -t ed25519-sk -w $DUMMY -N ''             -C tabby-test-fixture -f id_ed25519_sk
ssh-keygen -t ecdsa-sk   -w $DUMMY -N lab-passphrase -C tabby-test-fixture -f id_ecdsa_sk_pw
ssh-keygen -t ecdsa-sk   -w $DUMMY -N '' -O no-touch-required   -C tabby-test-fixture -f id_ecdsa_sk_notouch
ssh-keygen -t ecdsa-sk   -w $DUMMY -N '' -O verify-required     -C tabby-test-fixture -f id_ecdsa_sk_verify
ssh-keygen -t ed25519-sk -w $DUMMY -N '' -O application=ssh:lab -C tabby-test-fixture -f id_ed25519_sk_app
```

`id_ecdsa_sk_pw` is protected the way `ssh-keygen` does it when not told otherwise: `aes256-ctr`, bcrypt, 24 rounds. The files named `id_ecdsa_sk_pw_<suffix>` are copies of it under another cipher or number of rounds, and share its `.pub` file:

```sh
cp id_ecdsa_sk_pw id_ecdsa_sk_pw_<suffix>
ssh-keygen -p -P lab-passphrase -N lab-passphrase -Z <cipher> -a <rounds> -f id_ecdsa_sk_pw_<suffix>
```

| Suffix | Cipher | Rounds | Tabby |
|---|---|---|---|
| `aes128-ctr` | `aes128-ctr` | 16 | opens it |
| `aes192-ctr` | `aes192-ctr` | 5 | opens it |
| `aes128-cbc` | `aes128-cbc` | 8 | opens it |
| `aes192-cbc` | `aes192-cbc` | 3 | opens it |
| `aes256-cbc` | `aes256-cbc` | 1 | opens it |
| `aes256-gcm` | `aes256-gcm@openssh.com` | 16 | refuses the cipher |
| `chacha20-poly1305` | `chacha20-poly1305@openssh.com` | 16 | refuses the cipher |
| `rounds2000` | `aes256-ctr` | 2000 | refuses the number of rounds |

The low numbers of rounds keep the tests quick. They are no advice for a real key.

## The files in `not-sk/`

Ordinary keys, made with `ssh-keygen` in the same way:

```sh
ssh-keygen -t rsa -b 2048  -N '' -C tabby-test-fixture -f rsa
ssh-keygen -t ed25519      -N '' -C tabby-test-fixture -f ed25519
ssh-keygen -t ecdsa -b 256 -N '' -C tabby-test-fixture -f ecdsa
```

| File | Made from | With |
|---|---|---|
| `rsa_pw`, `ed25519_pw`, `ecdsa_pw` | a copy of the key | `ssh-keygen -p -P '' -N lab-passphrase` |
| `rsa_pem`, `ecdsa_pem` | a copy of the key | `ssh-keygen -p -P '' -N '' -m PEM` |
| `rsa_pem_pw` | a copy of `rsa` | `ssh-keygen -p -P '' -N lab-passphrase -m PEM` |
| `rsa_pkcs8` | a copy of `rsa` | `ssh-keygen -p -P '' -N '' -m PKCS8` |
| `rsa_pkcs8_pw` | a copy of `rsa` | `ssh-keygen -p -P '' -N lab-passphrase -m PKCS8` |
| `ed25519.pub` | | written by `ssh-keygen` beside `ed25519` |
| `ed25519-cert.pub` | `ed25519.pub` | `ssh-keygen -s <ca> -I tabby-test-fixture -n nobody -V 20200101:20200102` |
| `id_ecdsa_sk-cert.pub` | `keys/id_ecdsa_sk.pub` | the same command |

The certificate authority was an Ed25519 key that was deleted after the two signatures. Both certificates were valid for one day in 2020.

The rest were written by a script:

| File | Contents |
|---|---|
| `empty` | Nothing |
| `random.bin` | A zero byte and 255 random bytes |
| `sk_truncated` | `keys/id_ed25519_sk` with the last 20 bytes of its container cut off, inside whole armour lines |
| `sk_two_keys` | A container that says it holds two keys, with `keys/id_ecdsa_sk` and `keys/id_ed25519_sk` in it. OpenSSH reads and writes one key per file |
| `ed25519.ppk` | The key of `ed25519` as a PuTTY key file, format 2, not encrypted |

## `key-bytes.json`

One entry per private key file in `keys/`:

| Field | Meaning |
|---|---|
| `type` | Key type |
| `publicKeyFile` | The `.pub` file that goes with it |
| `fingerprint` | As `ssh-keygen -l` prints it |
| `cipher`, `kdf`, `rounds` | How the file is protected. `none`, `none` and 0 for a file without a passphrase |
| `passphrase` | `lab-passphrase`, or `null` for a file without one |
| `refused` | `null` when Tabby opens the file, otherwise the error it gives: `unsupported-cipher` or `too-many-rounds` |
| `application` | The application name in the key, `ssh:` unless the key was made with another |
| `flags` | The flags byte in the key: 1 asks for a touch, 4 for the PIN, 5 for both, 0 for neither |
| `serialized` | Hex of the key as `ssh-sk-helper` takes it: the bytes of the private section after the two check numbers, up to the comment |

The values do not come from the code under test. A second reader, written for the lab work behind this feature, produced them, and for the protected files it read copies that `ssh-keygen` itself had decrypted. As a check, `ssh-sk-helper` from OpenSSH 10.2p1 was given the `serialized` bytes of each key together with `sk-dummy.so`, and every signature it returned verified against the key's `.pub` file.
