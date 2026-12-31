# DKIM key handlers

Selected via `[dkim:<name>] handler=...`. The handler generates the key pair, deploys it on rollover to `keylocation/keyname` and publishes the public key as `<selector>._domainkey.<domain>` TXT record (enabled per domain with `dkim.<name>=auto`).

The selector is timestamped (`<keybasename>_<unixtime>`), so every rotation gets its own DNS record. The signing **service** config is rendered by the consuming [service handler](services.md), not by the dkim handler.

## openssl (recommended)

Local RSA key generation via the [cryptography](https://cryptography.io) library. No external service and no sudo needed – suitable for containers and CI.

| key | default | description |
|---|---|---|
| `keysize` | 2048 | RSA key size |
| `keybasename` | `key` | selector prefix |
| `keylocation` | `/var/lib/rspamd/dkim` | deployment directory (rollover) |
| `keyname` | `dkim.key` | deployment file name |
| `keep` | 2 | number of published keys left in DNS by cleanup, including the current one (at least 1) |

The private key is written with mode 0600.

## rspamd

Key generation via `rspamadm dkim_keygen` and deployment with `_rspamd:_rspamd` ownership (sudo). Use this on hosts where rspamd runs anyway and should keep the ownership convention.

Same config keys as the openssl handler.

## DNS publication

Enable per domain section:

```ini
[domain:example.org]
dkim.mydkim=auto       # publishes the public key of [dkim:mydkim]
```

### Removal of old keys

Cleanup removes outdated records by age, using the timestamp in the selector:

| entry | cleanup removes |
|---|---|
| `dkim.mydkim=auto` | keys of `[dkim:mydkim]` except the newest `keep` ones |
| `dkim.mydkim=` | all keys of `[dkim:mydkim]` (key is not published anymore) |
| `dkim.mydkim+=auto` | nothing |
| `dkim=auto:mydkim` | **every** other DKIM record of the domain, including those of other services; `keep` is ignored |

The keys of a section are recognized by the selector `<keybasename>_<unixtime>`, other selectors are not touched by the named entries. Set a different `keybasename` for each dkim section, and for each server if several servers publish keys for the same domain – otherwise they remove each other's keys.

The default `keep=2` leaves the previous key in place, so mails signed shortly before the rollover can still be verified.

The published TXT record has the form `v=DKIM1; k=rsa; p=<base64 DER SubjectPublicKeyInfo>`.
