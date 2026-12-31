# DKIM signing service handlers

Selected via `[service:<name>] handler=...`. The service handler renders its service-specific configuration from the dkim section result (deployed key path + selector) at rollover and reloads the service. The dkim handlers only provide the key – the config format is service knowledge and lives here.

Common config keys:

| key | default | description |
|---|---|---|
| `dkim` / `cert` | `auto` | references the `[dkim:<name>]` / `[cert:<name>]` section(s) to consume, `auto` for all; the service is reloaded after they are deployed |
| `reload` | `true` | reload the service after config deployment; set `false` when the service runs on another host or in a container |
| `certdestination` | – (disabled) | apache2/dovecot/postfix: pull the staged certificates of the referenced `cert=` sections into this directory at rollover (layout: `<certdestination>/<san>/`, same as the cert module deployment), before the reload |

The opendkim handler serves all referenced dkim sections, the rspamd handler only one: set `dkim=` if there are several. For mailcow see [below](#mailcow). Without any dkim section rspamd is only reloaded.

## opendkim

Writes the [OpenDKIM](http://www.opendkim.org) KeyTable and SigningTable for **every domain whose domain section references one of the dkim sections** and reloads opendkim.

| key | default | description |
|---|---|---|
| `keytablefile` | `/etc/opendkim/KeyTable` | KeyTable output path |
| `signingtablefile` | `/etc/opendkim/SigningTable` | SigningTable output path |

Generated entries (per domain):

```
# KeyTable
<selector>._domainkey.<domain> <domain>:<selector>:<keylocation>/<keyname>
# SigningTable
*@<domain> <selector>._domainkey.<domain>
```

The KeyTable references the **deployed** key location (`keylocation`/`keyname` from the dkim section), not the staging path – make sure the opendkim user can read it.

## Certificate pull for apache2 / dovecot / postfix

The systemd service handlers only reload the service – the certificates are normally deployed once by the cert module rollover (per `[cert:x] destination`) and referenced from the service's own config. Alternatively a service can pull the certificates itself into a service-specific directory:

```ini
[cert:mail]
# no destination needed for this certificate when only pulled services use it

[service:postfix]
handler=postfix
cert=mail
certdestination=/etc/postfix/ssl
```

At rollover (after the cert section is done – the `cert=` reference also drives the dependency wait) the staged cert/chain/fullchain/key files of every SAN are copied to `certdestination/<san>/` and the service is reloaded. Multiple cert sections can be referenced comma-separated; sections without a referenced cert section behave exactly as before.

## rspamd

Renders the rspamd DKIM signing config from the bundled template and reloads rspamd.

| key | default | description |
|---|---|---|
| `signingconfdestinationfile` | `/etc/rspamd/local.d/dkim_signing.conf` | output path of the rendered config |
| `signingconftemplatefile` | bundled template | Jinja2 template with `{{ keyfile }}` and `{{ keyselector }}` |

The bundled template sets `path`, `selector`, `use_esld = false` and `allow_username_mismatch = true` – override via `signingconftemplatefile` if you need more rspamd options.

## mailcow

Provides a [mailcow](https://mailcow.email) server with the certificate and the DKIM keys. TLSA records and DKIM keys are then rotated like for any other service, which mailcow does not do by itself.

At rollover the handler

1. copies the certificate and its key to `data/assets/ssl/` of mailcow,
2. reloads nginx and restarts the dovecot and postfix containers, so mail service is interrupted for some seconds,
3. imports the DKIM key by the mailcow API for every domain which references the dkim section. mailcow signs with the new key immediately.

| key | default | description |
|---|---|---|
| `mailcowdir` | `/opt/mailcow-dockerized` | directory containing `mailcow.conf` |
| `cert` | `auto` | the `[cert:<name>]` section to use, only one is possible; empty if mailcow keeps managing its certificate |
| `dkim` | `auto` | the `[dkim:<name>]` sections to use, one per domain; empty if mailcow keeps managing its keys |
| `apiurl` | `auto` | base URL of the mailcow UI, `auto`: `https://<MAILCOW_HOSTNAME>:<HTTPS_PORT>` |
| `apikeyfile` | – | file containing the API key, default is `API_KEY` of `mailcow.conf` |
| `reload` | `true` | `false`: only copy the certificate, do not reload and restart containers |
| `dockersock` | `unix://var/run/docker.sock` | docker socket, not needed with `reload=false` |

### Setup

In `mailcow.conf`:

```bash
# otherwise mailcow replaces the certificate by its own one
SKIP_LETS_ENCRYPT=y
# letters, digits and - only, e.g. from: openssl rand -hex 20
API_KEY=your-long-random-key
# addresses cryptdomainmgr connects from
API_ALLOW_FROM=172.22.1.1,127.0.0.1
```

Apply it with `docker compose up -d`. If the API denies the access, the error message contains the address to add to `API_ALLOW_FROM`. An API key created in the mailcow UI needs read-write access and has to be stored in the `apikeyfile` (mode 600).

Then add the sections as in [exampleconf/example_mailcow.conf](https://github.com/TheTesla/cryptdomainmgr/blob/master/exampleconf/example_mailcow.conf):

* All host names of the server (`MAILCOW_HOSTNAME`, `autodiscover.<domain>`, `autoconfig.<domain>`) need a domain section with the `cert=` of mailcow, as it uses one certificate for all of them. The challenge is answered by DNS, port 80 is not used.
* Each mail domain and alias domain needs a section with `dkim.<name>=auto`.
* Run as a user who can read `mailcow.conf`, write to `data/assets/ssl/` and use the docker socket, usually root.

A missing `SKIP_LETS_ENCRYPT=y` or API key is already reported in the prepare phase.

### Switching an existing server

The first rollover replaces the DKIM key created by mailcow. Its DNS record (selector `dkim` by default) is not removed automatically, delete it some days later. Do not create new keys in the mailcow UI for these domains: mailcow would sign with a key which is not published.

## Complete examples

* OpenDKIM: [exampleconf/example_dkim_opendkim.conf](https://github.com/TheTesla/cryptdomainmgr/blob/master/exampleconf/example_dkim_opendkim.conf)

```ini
[domain:example.org]
dkim.mydkim=auto

[dkim:mydkim]
handler=openssl
keysize=2048
keybasename=key
keyname=dkimfile.key
keylocation=/var/lib/opendkim/keys

[service:opendkim]
handler=opendkim
dkim=mydkim
keytablefile=/etc/opendkim/KeyTable
signingtablefile=/etc/opendkim/SigningTable
reload=true
```

* rspamd: see `[service:rspamd]` in [exampleconf/example_tlsa.conf](https://github.com/TheTesla/cryptdomainmgr/blob/master/exampleconf/example_tlsa.conf)
* mailcow: [exampleconf/example_mailcow.conf](https://github.com/TheTesla/cryptdomainmgr/blob/master/exampleconf/example_mailcow.conf)
