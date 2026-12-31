# DNS handlers

Selected via `[domain] handler=...`. DNS handlers publish all record types of the domain sections and the automatically derived records (TLSA from certificates, DKIM public keys, ACME challenge tokens).

## dnsuptools/inwx

Uses the [dnsuptools](https://github.com/TheTesla/dnsuptools) library with the INWX XML-RPC API.

Credentials are supplied via a config file referenced on the command line:

```ini
# inwxcreds.conf - keep at mode 600, never commit
[domain]
user=your-inwx-user
passwd=your-inwx-password
```

### Protect your INWX account

These credentials allow changing your DNS records, so use a separate INWX sub-account with DNS permissions only and protect the main account with two-factor authentication (2FA).

If the account used here has 2FA itself, add the shared secret. This is the text of the QR code shown when 2FA is activated:

```ini
[domain]
user=your-inwx-user
passwd=your-inwx-password
sharedsecret=your-shared-secret
```

The secret replaces the second factor: whoever gets this file can log in. Without `sharedsecret` the login to an account with 2FA fails and the run stops with an error.

!!! warning "TTL constraints"
    The INWX API accepts TTLs between 300 and 2764800 seconds. ACME challenge TXT records are written with TTL 300 for this reason.

## mock

A file-backed record store for testing – no network, no credentials. Record logic (TLSA hashing, add/delete decisions) still comes from real dnsuptools, so log output stays representative.

| key | default | description |
|---|---|---|
| `mockstore` | `/tmp/cryptdomainmgr_mockdns.json` | path of the JSON record store |

## Record types

Per domain section (`[domain:example.org]`):

| key | example | description |
|---|---|---|
| `ip4` / `ip6` | `ip4=1.2.3.4,1.2.3.5` | A/AAAA records, old values are removed on update |
| `mx` | `mx=mx1.example.org:10` | MX records with priority |
| `spf` | `spf=+mx,-ip4:0.1.2.3/24,~all` | SPF record |
| `dmarc` | `dmarc.p=quarantine dmarc.rua=mailto:...` | DMARC policy record |
| `caa` | `caa=0 issue letsencrypt.org` | CAA records, `caa=auto` allows the CAs of the certificates of the domain |
| `srv` | `srv._tcp=server:50:10:25` | SRV records |
| `dkim.<name>` | `dkim.mydkim=auto` | publishes the public key of `[dkim:mydkim]`, cleanup removes its [old keys](dkim.md#removal-of-old-keys) |
| `tlsa.<proto>.<port>` | `tlsa.tcp.443=auto:3:1:1` | TLSA records derived from the referenced certificate (`auto` = computed from the live certificate) |
| `cert` | `cert=mycert` | certificate(s) of the domain, comma separated, `auto` for all cert sections; also used for TLSA generation |
| `acme` | managed automatically | dns-01 challenge tokens, written/removed by the cert handler |

See [exampleconf/example_tlsa.conf](https://github.com/TheTesla/cryptdomainmgr/blob/master/exampleconf/example_tlsa.conf) for the full syntax of each type.
