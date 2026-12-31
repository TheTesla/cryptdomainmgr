# Certificate handlers

Selected via `[cert] handler=...`.

## acme (default)

ACMEv2 certificate issuance using [certbot's acme library](https://github.com/certbot/certbot).

!!! note "Legacy configurations"
    Configurations with `handler=dehydrated/...` are automatically translated and served by the acme handler: `--staging` in `extraflags` maps to the LetsEncrypt staging directory, non-letsencrypt CA names clear the CAA default. New configurations should use `handler=acme` directly.

### Config keys

| key | default | description |
|---|---|---|
| `ca` | LetsEncrypt production directory | ACME directory URL, e.g. `https://acme-staging-v02.api.letsencrypt.org/directory` for LetsEncrypt staging (untrusted test certificates, no production rate limits) |
| `caroot` | system trust store | CA bundle (PEM) to verify the ACME server; required for private/test CAs like pebble |
| `keysize` | 4096 | RSA key size for the certificate key |
| `email` | – | account contact email, required |
| `destination` | – | the files are deployed to `<destination>/<domain>/` by rollover; not needed if services pull the certificate (`certdestination`) |
| `renewdays` | a third of the lifetime | renew if the certificate expires in less than this number of days |
| `keyrenew` | true | create a new private key at every renewal; `false` keeps the key, so `3 1 1` TLSA records do not change |
| `caa` | LetsEncrypt | value for `caa=auto` of the domains, e.g. `0 issue ca.example`; empty for other CAs |
| `waitsec` | 9 | DNS propagation wait in seconds before the dns-01 challenge is answered |
| `extraflags` | – | `-x` or `--force` renews at every prepare, other flags are ignored |

### Behaviour

* A valid certificate is reused by prepare. It is renewed when it gets close to its expiry (`renewdays`) and when the domains, the CA or the key size change.
* Wildcards are supported with a section `[domain:*.example.org]`, alone or together with `[domain:example.org]` in one certificate. Their directory is named `_wildcard.example.org`.
* Private keys are written with mode 0600, in the staging directory and at every destination.
* If the CA reports a rate limit, the request is repeated after 2 minutes, 10 minutes, 1, 4 and 22 hours.
* Cleanup removes only outdated files named `<cert|chain|fullchain|privkey>-<timestamp>.pem`, other files at the destination are not touched.

* dns-01 challenges are published automatically: for every domain in the certificate the handler calls the configured domain handler (`cryptdomainmgr --update` mechanism in-process), the challenge TXT records are written with **TTL 300** (the minimum the INWX API accepts) to avoid stale resolver caches when several certificates share one domain.
* On validation failure the handler retries with a fresh order and an exponential propagation wait (9 → 27 → 81 → 243 s) – an invalid authorization invalidates the whole order, so each retry re-orders and re-publishes new tokens.
* Account keys are persisted per cert section and re-used (idempotent registration).
* Output layout per domain: `cert.pem`, `fullchain.pem`, `chain.pem`, `privkey.pem` – timestamped files with stable symlinks, so downstream consumers that resolve symlinks keep working across renewals.

### Example

```ini
[cert]
handler=acme
email=you@example.org
keysize=4096

[cert:mycert]
# deployed to /etc/ssl/cdm/<domain>/
destination=/etc/ssl/cdm
```

For LetsEncrypt staging add `ca=https://acme-staging-v02.api.letsencrypt.org/directory` to the `[cert]` section (see `exampleconf/example_acme.conf`).
