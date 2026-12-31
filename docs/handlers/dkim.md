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
| `keep` | 2 | keys left in DNS by cleanup: a number including the current key (`2`), or how long a key is kept after it was replaced (`36h`, `14d`, `2w`) |

The private key is written with mode 0600.

## rspamd

Key generation via `rspamadm dkim_keygen` and deployment with `_rspamd:_rspamd` ownership (sudo). Use this on hosts where rspamd runs anyway and should keep the ownership convention.

Same config keys as the openssl handler.

## DNS publication

Enable per domain section:

```ini
[domain:example.org]
# publishes the public key of [dkim:mydkim]
dkim.mydkim=auto
```

### Removal of old keys

Cleanup removes outdated records by age, using the timestamp in the selector:

| entry | cleanup removes |
|---|---|
| `dkim.mydkim=auto` | keys of `[dkim:mydkim]` except those to `keep` |
| `dkim.mydkim=` | all keys of `[dkim:mydkim]` (key is not published anymore) |
| `dkim.mydkim+=auto` | nothing |
| `dkim=auto:mydkim` | **every** other DKIM record of the domain, including those of other services; `keep` is ignored |

The keys of a section are recognized by the selector `<keybasename>_<unixtime>`, other selectors are not touched by the named entries. Set a different `keybasename` for each dkim section, and for each server if several servers publish keys for the same domain – otherwise they remove each other's keys. If they have to share one, use a `keep` time clearly longer than the renewal cycle of every server.

The default `keep=2` leaves the previous key in place, so mails signed shortly before the rollover can still be verified.

With a time, e.g. `keep=14d`, a key is removed when the next newer key is older than that. The time counts from the creation of the newer key in the prepare phase, so it has to cover the wait until rollover as well. The newest key always stays. Outdated keys are only removed when a cleanup phase runs, they may stay longer than configured.

The published TXT record has the form `v=DKIM1; k=rsa; p=<base64 DER SubjectPublicKeyInfo>`.
