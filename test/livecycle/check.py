"""Compares the files with the DNS (asks the name server directly)."""
import base64, glob, hashlib, json, os, re, subprocess, sys
from cryptography import x509
from cryptography.hazmat.primitives import serialization as ser

RUN = os.path.join(os.path.dirname(os.path.realpath(__file__)), 'run')
DOMAIN, NS = 'test.entroserv.de', '@ns.inwx.de'
phase = sys.argv[1] if len(sys.argv) > 1 else ''
bad = 0

def check(ok, text):
    global bad
    bad += not ok
    print('  {} {}'.format('ok    ' if ok else 'ERROR ', text))

def dig(name, rrtype):
    p = subprocess.run(['dig', '+short', '+time=5', NS, name, rrtype], capture_output=True, text=True)
    if p.returncode:
        sys.exit('DNS query failed: ' + p.stdout + p.stderr)
    # dig reports a timeout followed by a successful retry as comment
    return [l for l in p.stdout.splitlines() if not l.startswith(';')]

def spki(key):
    return key.public_bytes(ser.Encoding.DER, ser.PublicFormat.SubjectPublicKeyInfo)

def tlsaOf(certfile):
    cert = x509.load_pem_x509_certificate(open(certfile, 'rb').read())
    return cert, '311' + hashlib.sha256(spki(cert.public_key())).hexdigest()

def dkimInDns(selector):
    txt = ''.join(re.findall(r'"([^"]*)"', ' '.join(dig(selector + '._domainkey.' + DOMAIN, 'TXT'))))
    m = re.search(r'p=([A-Za-z0-9+/=]+)', txt)
    return m.group(1) if m else None

statefile = os.path.join(RUN, 'state', 'state.json')
state = json.load(open(statefile))['substate'] if os.path.exists(statefile) else {}
result = lambda mod, sec: state.get(mod, {}).get('substate', {}).get(sec, {}).get('result', {})
tlsa = [re.sub(r'\s', '', l).lower() for l in dig('_443._tcp.' + DOMAIN, 'TLSA')]
caa = dig(DOMAIN, 'CAA')
print('== DNS at', NS)
print('  CAA ', caa)
print('  TLSA', [t[:3] + ' ' + t[3:15] + '...' for t in tlsa])

# remember every selector, they can not be listed by DNS
seenfile = os.path.join(RUN, 'selectors.txt')
seen = open(seenfile).read().split() if os.path.exists(seenfile) else []
current = result('dkim', 'testdkim').get('keyname')
if current and current not in seen:
    seen.append(current)
    open(seenfile, 'w').write('\n'.join(seen) + '\n')
keys = {s: dkimInDns(s) for s in seen}
print('  DKIM', {s: 'present' if k else 'removed' for s, k in keys.items()})

print('== Checks')
if phase == 'teardown':
    check(not tlsa, 'no TLSA records left')
    check(not any(keys.values()), 'no test DKIM keys left')
    check(not dig('_acme-challenge.' + DOMAIN, 'TXT'), 'no ACME record left')
    print('RESULT:', 'ok' if not bad else '{} error(s)'.format(bad))
    sys.exit(1 if bad else 0)
if phase == 'update':
    check(caa == ['0 issue "letsencrypt.org"'], 'CAA allows letsencrypt.org only')

new = result('cert', 'testcert').get('fullchainfile')
if new:
    cert, h = tlsaOf(new)
    names = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
    print('  Certificate of', cert.not_valid_before_utc, 'issuer', cert.issuer.rfc4514_string())
    check(set(names) == {DOMAIN, '*.' + DOMAIN}, 'newest certificate is valid for {}'.format(sorted(names)))
    check(h in tlsa, 'TLSA of the newest certificate is published')
if current:
    check(bool(keys[current]), 'newest DKIM key is published')

live = sorted(glob.glob(os.path.join(RUN, 'ssl', '*', 'fullchain.pem')))
for f in live:
    cert, h = tlsaOf(f)
    keyfile = os.path.join(os.path.dirname(f), 'privkey.pem')
    key = ser.load_pem_private_key(open(keyfile, 'rb').read(), None)
    where = os.path.basename(os.path.dirname(f))
    check(h in tlsa, 'TLSA of the deployed certificate is published ({})'.format(where))
    check(spki(key.public_key()) == spki(cert.public_key()), 'key matches the certificate ({})'.format(where))
    check(os.stat(keyfile).st_mode & 0o77 == 0, 'key is readable by the owner only ({})'.format(where))
dkimfile = os.path.join(RUN, 'dkim', 'dkim.key')
if os.path.exists(dkimfile):
    pub = base64.b64encode(spki(ser.load_pem_private_key(open(dkimfile, 'rb').read(), None).public_key())).decode()
    check(pub in keys.values(), 'deployed DKIM key is published')
if phase == 'rollover':
    check(len(live) == 2, 'certificate deployed for domain and wildcard')
if phase == 'cleanup':
    check(len(tlsa) == 1, 'only one TLSA record left')
    check(sum(map(bool, keys.values())) == 1, 'only one test DKIM key left')
print('RESULT:', 'ok' if not bad else '{} error(s)'.format(bad))
sys.exit(1 if bad else 0)
