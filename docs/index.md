# cryptdomainmgr

Automate all your cryptographic needs!

* Automatic certificate renewal via ACME (LetsEncrypt or any ACMEv2 CA)
* DKIM key rotation with rspamd, OpenDKIM or mailcow
* Certificates for apache2, postfix, dovecot, traefik and [mailcow](handlers/services.md#mailcow)
* Automatic DNS record updates (TLSA, DKIM, CAA, DMARC, SPF, A/AAAA, MX, SRV, ...)
* Zero downtime: a **prepare → rollover → cleanup** phase model keeps old records valid while new ones propagate

Configure once and always stay up to date.

## Installation

Python 3.11 or newer is required.

```bash
# system libraries needed by dnsuptools (pycurl) and acme
apt install -y libcurl4-openssl-dev libssl-dev

# from PyPI
pip install cryptdomainmgr
```

or from a git checkout:

```bash
git clone https://github.com/TheTesla/cryptdomainmgr
cd cryptdomainmgr
poetry build && pip install dist/cryptdomainmgr-*.whl
```

## Quickstart

Create a config file, e.g. `cdm.conf` (comments need their own line):

```ini
[cdm]
statedir=/var/lib/cryptdomainmgr
# do not start a phase earlier than 2 days after the previous one
mininterval=172800

[domain]
# DNS provider, credentials see below
handler=dnsuptools/inwx

[domain:example.org]
# use the certificate section "mycert"
cert=mycert
# TLSA records are derived from the certificate
tlsa.tcp.443=auto:3:1:1

[cert]
handler=acme
email=you@example.org
keysize=4096
# LetsEncrypt staging for tests:
# ca=https://acme-staging-v02.api.letsencrypt.org/directory

[cert:mycert]
# deployed to /etc/ssl/cdm/example.org/
destination=/etc/ssl/cdm
```

and a separate file `inwxcreds.conf` for the DNS API credentials (`chmod 600 inwxcreds.conf`):

```ini
[domain]
user=your-inwx-user
passwd=your-inwx-password
```

Publish the static records (CAA, A/AAAA, ...) once and after changing them:

```bash
cryptdomainmgr --update cdm.conf inwxcreds.conf
```

Then start the next phase regularly, e.g. daily by cron or a systemd timer:

```bash
cryptdomainmgr --next cdm.conf inwxcreds.conf
```

| phase | |
|---|---|
| `--prepare` | create certificate and keys, publish new TLSA/DKIM records |
| `--rollover` | deploy certificate and keys, reload services |
| `--cleanup` | remove old records and files |

!!! warning "Wait between the phases"
    Resolvers cache the old records. Do not run `--rollover` before the TTL of the records has expired after `--prepare`, and `--cleanup` not before mails signed with the old DKIM key are delivered. `mininterval` takes care of this: a phase started too early is skipped.

Certificates are renewed in the last third of their lifetime, DKIM keys are replaced in every cycle.

## Where to go from here

* [Handler reference](handlers/cert.md) – certificate, DKIM, DNS and service handlers with all config keys
* [Configuration](config.md) – config file mechanics (multiple files, `--config-content`, priority)
* [Architecture](architecture.md) – phase model, handler dispatch, state handling
* [Testing](testing.md) – offline suite, pebble e2e, live test gates
* [Example configurations](https://github.com/TheTesla/cryptdomainmgr/tree/master/exampleconf)

## External services

* Domain certificates: [letsencrypt.org](https://letsencrypt.org) (or any ACMEv2 CA)
* DNS record updates: [inwx.de](https://inwx.de)

## Contributions

If you like the project feel free to give me a star.
Please let us know if you use this project.

All kind of contributions are welcome.
