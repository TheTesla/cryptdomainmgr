# Configuration

## Sources and priority

Multiple config files are allowed and are merged with priority (later files / later sections override earlier ones):

```bash
cryptdomainmgr --prepare base.conf overrides.conf
```

A missing or unreadable config file is an error. Comments need their own line (`#` within a value belongs to the value), `%` has no special meaning.

Config content can also be passed directly as an argument (double spaces become line breaks):

```bash
cryptdomainmgr --prepare --config-content '[cdm]  statedir=/tmp/cdm  [domain]  handler=dnsuptools/inwx'
```

## Section layout

| section | purpose |
|---|---|
| `[cdm]` | global settings, see below |
| `[domain:<domain>]` | DNS records of a domain, references cert/dkim sections |
| `[cert]` / `[cert:<name>]` | certificate issuance, `[cert]` holds defaults for all named sections |
| `[dkim]` / `[dkim:<name>]` | DKIM key generation |
| `[service:<name>]` | services consuming certs/keys (reload, config rendering) |

`DEFAULT` sections define defaults inherited by the named sections of the same module.

### Global settings `[cdm]`

| key | default | description |
|---|---|---|
| `statedir` | `/var/cryptdomainmgr` | state file, staging files, account and private keys |
| `mininterval` | 0 | minimum seconds between two phases (`--update` excepted): a phase started earlier is skipped. Use at least the TTL of the DNS records, better a few days |
| `postwait` | – | seconds to wait at the end of a phase, for running the phases in a loop |

## Cross references

Sections reference each other by name:

```ini
[domain:example.org]
# TLSA records are derived from this cert section
cert=mycert
# the DKIM public key of [dkim:mydkim] is published
dkim.mydkim=auto

[service:opendkim]
# the service consumes this dkim section
dkim=mydkim
```

The value `auto` refers to all sections of the module (for `cert=auto` of a domain: except those used as `inherit` parent). It is the default of the services, which therefore wait for all certificates.

A domain skips references to missing cert sections with a warning. A reference to a missing dkim section, or a service waiting for a section which does not exist, is an error: the run fails and `--next` repeats the phase.

## Section inheritance

Named sections can inherit from other sections with the `inherit` key (multiple levels, comma-separated parents allowed, the section's own keys win):

```ini
# module base: defaults for ALL certificates
[cert]
handler=acme
email=hostmaster@example.org

# group level: shared by all mail certificates,
# the bare module name references [cert]
[cert:mail]
inherit=cert
destination=/etc/mail-certs
tlsa.tcp.25=auto:3:1:1
tlsa.tcp.587=auto:3:1:1

# concrete certificate: only the differences, overrides the group value
[cert:mail-smtp]
inherit=cert:mail
tlsa.tcp.587=auto:3:1:1
```

Sections that no domain references (pure group sections like `[cert:mail]` above) are skipped by the phase runs – they only act as inheritance parents.

Precedence (lowest to highest): built-in handler defaults → module base section `[cert]` → inherited group values → the section's own keys.

## Credentials

DNS API credentials (`[domain] user=... passwd=...`) belong in a separate file with mode 600, referenced on the command line. The file is never committed (the repo ships only an encrypted example). Credentials never appear on the command line of handler calls – the acme handler publishes challenge records in-process.

## Docker

The image `entroserv/cryptdomainmgr` reads the config files from `/etc/cryptdomainmgr/`. It runs all phases once at start and repeats them forever:

```bash
docker run -v ./config:/etc/cryptdomainmgr:ro -v cdm-state:/var/lib/cryptdomainmgr entroserv/cryptdomainmgr
```

Keep the `statedir` in a volume, otherwise a new certificate is requested at every start.

| variable | default | description |
|---|---|---|
| `CDM_PHASE_PAUSE` | 172800 | seconds to wait before each repeated phase, not used if `postwait` is configured |

Instead of the variable, config content for the repeated phases can be passed as argument, e.g. `"[cdm]    postwait=172800"`.
