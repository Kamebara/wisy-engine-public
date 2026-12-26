# Security Policy

## Reporting a vulnerability

Please use the [WISY security contact](https://wisy.network/security) to report vulnerabilities
privately. When available, you can also use
[GitHub private vulnerability reporting](https://github.com/Kamebara/wisy-engine-public/security/advisories/new).
Keep the details out of public issues, discussions and pull requests while maintainers investigate.

Include the affected version or commit, the binding and platform, what you expected, what happened
and the steps needed to reproduce it with disposable test data. Never send a DNA code or backup QR,
private keys, account credentials, access tokens or private messages. Redact logs before sharing.

Contributors and maintainers who find a possible security issue during review should use the same
private channels. If you would like to help test a fix, tell us which platforms you can check.

## What to expect

- We aim to acknowledge a report within a few days.
- We will keep you informed as we investigate and work on a fix.
- We will credit reporters who wish to be credited once a fix is released.

## Scope

This repository holds the cryptographic engine. Issues in the protocol, primitives, key handling, or
bindings are in scope. Issues in a specific application belong in that application's repository.

## Withdrawn releases

**`0.14.0-rc.2` — do not use.** Its device-enrollment ceremony sealed the account's **whole DNA
backup** — the identity signing seed, the identity ECDH scalar and the Vault seed — into the grant
handed to a device being taken in. Every enrolled browser was therefore a complete account: taking one
device meant taking the recovery authority, the identity could be cloned anywhere from what the second
machine held, and revoking that device withdrew nothing, because the withdrawn machine still held the
seed every key in the account is derived from.

It is left on npm rather than unpublished: removing a version breaks every lockfile that resolved it
and tells nobody why. What replaces it is a delegated model — the enrolled device signs with its own
device key and is accepted because the identity signed the *package* naming it (`delegation`), and
reaches the account's own private state through a drawn, per-device-wrapped, revocable key
(`keyring`). No seed crosses in either direction.

The security property that version did not have, and that the replacement is built to:

> A compromised enrolled device may expose only that device and the scoped material already delivered
> to it. It must not obtain the account's recovery authority, clone the identity elsewhere, or survive
> a valid revoke by holding the identity seed.
