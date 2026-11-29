# liskov-self-custody-signer

Public Rust workspace for the ADR-0012 self-custody signer.

The `liskov-self-custody-signer` binary is a user-run daemon. It stores the
tenant's sr25519 Acurast seed in an encrypted local keystore, dials out to
`liskov-rs`, verifies deploy-lifecycle signing requests, signs only accepted
calls, submits accepted transactions directly to Acurast RPC, and returns the
finalized transaction result.

## Install

Download the `v0.3.1` release for your platform from
<https://github.com/proof-computer/liskov-self-custody-signer/releases/tag/v0.3.1>.
Each release includes four archives plus `SHA256SUMS`:

- `liskov-self-custody-signer-v0.3.1-x86_64-unknown-linux-gnu.tar.gz`
- `liskov-self-custody-signer-v0.3.1-x86_64-apple-darwin.tar.gz`
- `liskov-self-custody-signer-v0.3.1-aarch64-apple-darwin.tar.gz`
- `liskov-self-custody-signer-v0.3.1-x86_64-pc-windows-msvc.zip`

Verify the archive against the published checksums before running it:

```sh
curl -fsSL -O https://github.com/proof-computer/liskov-self-custody-signer/releases/download/v0.3.1/SHA256SUMS
curl -fsSL -O https://github.com/proof-computer/liskov-self-custody-signer/releases/download/v0.3.1/liskov-self-custody-signer-v0.3.1-x86_64-unknown-linux-gnu.tar.gz
sha256sum --check --ignore-missing SHA256SUMS
tar -xzf liskov-self-custody-signer-v0.3.1-x86_64-unknown-linux-gnu.tar.gz
./liskov-self-custody-signer-v0.3.1-x86_64-unknown-linux-gnu/liskov-self-custody-signer --version
```

`--version` prints `0.3.1` plus the git sha baked into that build.

## Init

Seed import is stdin-only:

```sh
liskov-self-custody-signer init --keystore signer-keystore.json --seed-hex-stdin
```

`stdin` must contain exactly one `0x`-prefixed 32-byte seed. The keystore
passphrase must come from `--keystore-passphrase` or
`LISKOV_SELF_CUSTODY_SIGNER_PASSPHRASE`. `init` prints only the derived SS58
address.

### If your key is a recovery phrase

`init` takes a raw 32-byte seed, not a mnemonic — the daemon has no BIP39
support at all. A recovery phrase must be converted first, and **not** with a
stock BIP39 derivation: Substrate's sr25519 keys use the `substrate-bip39`
mini-secret, so a plain BIP39 64-byte seed yields a valid-looking but different
account. Funding that account would strand the funds where the daemon cannot
sign for them.

Either tool produces the right value:

```sh
# subkey prints it as "Secret seed"
subkey inspect "<your twelve words>"
```

```js
// @polkadot/util-crypto computes the same 32 bytes
import { cryptoWaitReady, mnemonicToMiniSecret } from '@polkadot/util-crypto';
await cryptoWaitReady();
const miniSecret = mnemonicToMiniSecret('<your twelve words>');  // 32 bytes
```

Write that value, `0x`-prefixed, to a file with a restrictive umask, pass it on
stdin, and remove it afterwards:

```sh
umask 077
printf '0x%s' "<64 hex chars>" > seed.mini
liskov-self-custody-signer init --keystore signer-keystore.json --seed-hex-stdin < seed.mini
shred -u seed.mini
```

**Check the address before funding anything.** The SS58 address `init` prints
must equal the one your derivation tool reported. If they differ, the keystore
holds a different key than you think it does; stop rather than send ACU to it.

The keystore JSON uses Argon2id plus AES-256-GCM. The plaintext seed is never
logged or written outside the encrypted keystore.

## Run

The flat command printed by `proof liskov application signer pair APP` is still supported:

```sh
liskov-self-custody-signer \
  --control-plane-url wss://api.liskov.proof.computer/api/custody/signer \
  --pairing-token <token> \
  --keystore-path signer-keystore.json \
  --max-reward-per-request-planck 1000000000000 \
  --tx-fee-buffer-planck 100000000 \
  --spend-window-planck 5000000000000 \
  --spend-window-seconds 86400
```

`--control-plane-url` is used **verbatim**: the daemon appends query parameters
to it but never a scheme or a path. It must therefore be the complete websocket
URL, `wss://` and `/api/custody/signer` included. An `https://` URL fails as
`URL error: URL scheme not supported`, and a bare host fails the handshake. The
host is `api.liskov.proof.computer` — the flat apex `liskov.proof.computer` was
withdrawn and no longer resolves.

After the first successful challenge-response, the daemon stores a
`*.ready.json` binding beside the keystore. A fresh pairing token replaces
that saved binding. Restarting with a token that was already used reconnects
on the binding.

Config can also be supplied as JSON via `--config`. CLI flags override
environment variables, which override config-file values. Supported fields are
`controlPlaneUrl`, `pairingToken`, `keystorePath`, `acurastRpcUrl`,
`acurastRpcBearerToken`, `ss58Format`, `maxRewardPerRequestPlanck`,
`txFeeBufferPlanck`, `spendWindowPlanck`, and `spendWindowSeconds`.

Relevant environment variables:

- `LISKOV_SELF_CUSTODY_SIGNER_PASSPHRASE`
- `LISKOV_SIGNER_CONTROL_PLANE_URL`
- `LISKOV_SIGNER_PAIRING_TOKEN`
- `LISKOV_SIGNER_KEYSTORE`
- `LISKOV_ACURAST_RPC_URL`
- `LISKOV_ACURAST_RPC_TOKEN`
- `LISKOV_SIGNER_SS58_FORMAT`
- `LISKOV_SIGNER_MAX_REWARD_PER_REQUEST_PLANCK`
- `LISKOV_SIGNER_TX_FEE_BUFFER_PLANCK`
- `LISKOV_SIGNER_SPEND_WINDOW_PLANCK`
- `LISKOV_SIGNER_SPEND_WINDOW_SECONDS`

From 0.3.0 the signer reads the Acurast RPC endpoint and token as
`LISKOV_ACURAST_RPC_URL` and `LISKOV_ACURAST_RPC_TOKEN`; v0.2.0 and earlier
read `LISKOV_SIGNER_ACURAST_RPC_URL` and `PROOF_ACURAST_RPC_BEARER_TOKEN`
instead.

Reward caps and a positive transaction-fee buffer are required at startup. Spend
reservations are persisted beside the keystore before signing so restarts do not
reset the local rolling cap.

## Verification

The signer fails closed. It independently compares the request's Acurast
genesis hash, runtime version, transaction version, and metadata hash against
the connected RPC, decodes the unsigned call bytes with runtime metadata, and
accepts only:

- `acurast.register`
- `acurastMarketplace.deploy`
- `acurast.setEnvironments`
- `acurast.deregister`

The daemon picks up Acurast runtime upgrades without a restart. If the spec
version, transaction version, or metadata hash differs, it re-reads the
runtime from its Acurast RPC once and compares again. It refuses signing
when the request and the chain still disagree or the runtime read fails.

`Balances::transfer` and all other value-movement calls are deliberately
excluded. `register` and `deploy` must also fit the per-slot request cap; their
total reward escrow (`reward * slots`) must fit the local per-request cap and
the local rolling spend window.

Before submitting, the daemon checks the signer's Acurast free balance. For
`register` and marketplace `deploy`, free balance must cover decoded total
reward escrow (`reward * slots`) plus `txFeeBufferPlanck`. For
`setEnvironments` and `deregister`, free balance must cover the same fee
buffer. Insufficient balance is rejected locally as `insufficient_acu_balance`;
no extrinsic is submitted.

The shared protocol crate also freezes the
`proof.liskov.signer-secret-release.v1` request, ciphertext-only result, and
stable refusal shapes. The current daemon does not advertise that capability:
until a release engine can independently verify every binding and replay
subject, it returns `signer_unavailable` and never falls back to managed
custody. The canonical signing vector is checked in under `fixtures/`.

## Validation

Run from the repository root:

```sh
cargo fmt --all --check
cargo clippy --all-targets --all-features --locked -- -D warnings
cargo build --workspace --all-targets --locked
cargo test --workspace --all-features --locked
```

## License

From version `0.3.0`, this repository is licensed under the Functional Source
License, Version 1.1, with Apache 2.0 as the future license
(SPDX `FSL-1.1-ALv2`); see [`LICENSE`](LICENSE). The licensor is
Moose Labs Ltd.

You may use, copy, modify, build and redistribute the signer for any purpose
other than a Competing Use: making it available to others in a commercial
product or service that substitutes for the signer, substitutes for another
product or service we offer using it, or offers the same or substantially
similar functionality. Internal use, non-commercial education and
non-commercial research are permitted; the `LICENSE` text governs. Each version
becomes available under the Apache License, Version 2.0 on the second
anniversary of the date it is made available.

Release `v0.2.0` and every earlier release remain licensed under Apache-2.0,
the license they shipped with.
