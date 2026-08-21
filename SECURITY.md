# Security Policy

## Reporting a vulnerability

If you believe you have found a security vulnerability, please report it privately. Do not open a
public issue for security reports.

- Use GitHub's private vulnerability reporting for this repository, or
- Email the maintainers at the address listed on the organization profile.

Please include enough detail to reproduce the issue: affected version or commit, a description of the
problem, and a proof of concept if you have one.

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
