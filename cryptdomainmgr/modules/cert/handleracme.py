#!/usr/bin/env python3
# -*- encoding: UTF8 -*-

#######################################################################
#
#    Copyright (c) 2026 Stefan Helmert <stefan.helmert@t-online.de>
#
#######################################################################

# ACME certificate handler based on the acme library (certbot's ACME
# protocol implementation) instead of the bundled bash dehydrated.
#
# The dns-01 challenge token is published through the same mechanism as
# in the dehydrated handler: a cryptdomainmgr --update run per domain
# using the domain handler configured in the domain section (e.g.
# dnsuptools/inwx or mock for tests). Combine with the pebble ACME test
# server for fully local offline runs.

import json
import os
import re
import time
from datetime import datetime, timedelta, timezone

import josepy
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from acme import client, messages, challenges, crypto_util, errors
from simpleloggerplus import simpleloggerplus as log
from cryptdomainmgr.cdmstatehandler import StateHandler
from cryptdomainmgr.modules.common.cdmfilehelper import domainDirName, makeDir, openPrivate
from cryptdomainmgr.modules.common.cdmphasehelper import loadHandler

defaultConfig = {'keysize': 4096}

DEFAULTCA = 'https://acme-v02.api.letsencrypt.org/directory'
ACME_RETRY_DEADLINE_SECONDS = 90
# pauses before a rate limited request is repeated, about a day in total
RATELIMIT_WAITS = (125, 625, 3125, 15625, 78125)
FORCEFLAGS = ('x', 'force')


def _privatePem(key):
    return key.private_bytes(serialization.Encoding.PEM,
                             serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption())


def _createKey(keysize):
    return rsa.generate_private_key(public_exponent=65537, key_size=int(keysize))


def _saveKey(keyFilename, key):
    with openPrivate(keyFilename) as f:
        f.write(_privatePem(key))


def _loadKey(keyFilename):
    if not os.path.isfile(keyFilename):
        return None
    with open(keyFilename, 'rb') as f:
        return serialization.load_pem_private_key(f.read(), password=None)


def _updateDomainRecord(domainAccessTable, domain, tokens):
    # publish the acme challenge tokens in-process: call the configured
    # domain handler directly (same dispatch as domain/main.py) instead of
    # spawning a cryptdomainmgr subprocess - no credentials on the command
    # line and no shell involved
    if domain not in domainAccessTable:
        # a wildcard is validated by a record of its base domain
        domainConfig = dict(domainAccessTable['*.' + domain])
    else:
        domainConfig = dict(domainAccessTable[domain])
    domainConfig['acme'] = tokens
    loadHandler('domain', domainConfig).update(domainConfig, StateHandler(), domain)


def _splitFullchain(fullchainPem):
    blocks = re.findall(r'-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----',
                        fullchainPem, flags=re.DOTALL)
    return blocks[0], '\n'.join(blocks[1:])


def _loadIssued(filename):
    if not os.path.isfile(filename):
        return None
    with open(filename) as f:
        return json.load(f)


def _renewalReason(certConfig, issued, request):
    """Why a new certificate is needed, None if the current one is reused."""
    if [e for e in certConfig.get('extraflags', []) if e.lstrip('-') in FORCEFLAGS]:
        return 'forced by extraflags'
    if issued is None:
        return 'no certificate yet'
    if issued['request'] != request:
        return 'domains, CA or key size changed'
    if not all(os.path.isfile(issued['result'][k]) for k in ['certfile', 'fullchainfile', 'chainfile', 'keyfile']):
        return 'certificate files are missing'
    with open(issued['result']['certfile'], 'rb') as f:
        cert = x509.load_pem_x509_certificate(f.read())
    if 'renewdays' in certConfig:
        renewBefore = timedelta(days=int(certConfig['renewdays']))
    else:
        renewBefore = (cert.not_valid_after_utc - cert.not_valid_before_utc) / 3
    remaining = cert.not_valid_after_utc - datetime.now(timezone.utc)
    if remaining < renewBefore:
        return 'expires in {} days'.format(remaining.days)
    log.info('Certificate is valid for {} days, it is renewed in the last {} days'.format(remaining.days, renewBefore.days))
    return None


def _retryRateLimited(request):
    for wait in RATELIMIT_WAITS + (None,):
        try:
            return request()
        except messages.Error as e:
            if 'rateLimited' != e.code or wait is None:
                raise
            log.warn('Rate limit of the CA reached: {}'.format(e))
            log.warn('  -> Retrying in {} s'.format(wait))
            time.sleep(wait)


def _connect(ca, email, accountKey, certConfig):
    # requests also accepts a CA bundle path as verify_ssl value
    net = client.ClientNetwork(accountKey, verify_ssl=certConfig.get('caroot', True))
    directory = messages.Directory.from_json(net.get(ca).json())
    acmeClient = client.ClientV2(directory, net=net)
    try:
        acmeClient.new_account(messages.NewRegistration.from_data(
            email=email, terms_of_service_agreed=True))
        log.info('Registered ACME account')
    except errors.ConflictError as e:
        # account key already registered, reuse the existing account
        net.account = messages.RegistrationResource(uri=e.location)
    return acmeClient


def _order(acmeClient, jwk, csrPem, domainAccessTable, wait):
    """Place an order and answer its dns-01 challenges."""
    order = acmeClient.new_order(csrPem)
    # the CA may have validated a domain recently, nothing to prove then
    pending = [a for a in order.authorizations if messages.STATUS_VALID != a.body.status]
    answers = []
    tokens = {}
    for authz in pending:
        domain = authz.body.identifier.value
        challs = [c for c in authz.body.challenges if isinstance(c.chall, challenges.DNS01)]
        if 0 == len(challs):
            raise RuntimeError('no dns-01 challenge offered for {}'.format(domain))
        answers.append(challs[0])
        # a domain and its wildcard share the record name
        tokens.setdefault(domain, []).append(challs[0].chall.validation(jwk))
    try:
        for domain, values in tokens.items():
            log.info('Publishing dns-01 challenge for {}'.format(domain))
            _updateDomainRecord(domainAccessTable, domain, values)
        if 0 < len(answers):
            log.info('Waiting {} s for DNS propagation of the challenge records'.format(wait))
            time.sleep(wait)
        for challb in answers:
            acmeClient.answer_challenge(challb, challb.chall.response(jwk))
        return acmeClient.poll_and_finalize(
            order, deadline=datetime.now() + timedelta(seconds=ACME_RETRY_DEADLINE_SECONDS))
    finally:
        for domain in tokens:
            _updateDomainRecord(domainAccessTable, domain, '')


def _issue(acmeClient, jwk, csrPem, domainAccessTable, waitsec):
    # an invalid authorization invalidates the whole order: retry with a
    # fresh one and the triple DNS propagation wait
    for factor in (1, 3, 9, 27):
        try:
            return _order(acmeClient, jwk, csrPem, domainAccessTable, waitsec * factor)
        except errors.ValidationError as e:
            if 27 == factor:
                raise
            log.warn('dns-01 validation failed, maybe due to DNS caching interval: {}'.format(e))
            log.warn('  -> Retrying with a longer propagation wait')


def prepare(certConfig, certState, statedir, domainList, domainAccessTable):
    if 'acme' != certConfig['handler'].split('/')[0]:
        return
    if 0 == len(domainList):
        return

    ca = certConfig.get('ca', DEFAULTCA)
    keysize = int(certConfig.get('keysize', 4096))
    certState.setOpStateRunning()

    issuedFilename = os.path.join(statedir, 'issued.json')
    issued = _loadIssued(issuedFilename)
    request = {'ca': ca, 'keysize': keysize, 'domains': sorted(domainList)}
    reason = _renewalReason(certConfig, issued, request)
    if reason is None:
        certState.registerResult(issued['result'])
        certState.setOpStateDone()
        return
    log.info('Requesting a certificate: {}'.format(reason))

    accountdir = os.path.join(statedir, 'accounts')
    makeDir(accountdir)
    accountKeyFilename = os.path.join(accountdir, 'account.key')
    accountKey = _loadKey(accountKeyFilename)
    if accountKey is None:
        accountKey = _createKey(4096)
        _saveKey(accountKeyFilename, accountKey)
    jwk = josepy.JWKRSA(key=accountKey)

    certKeyFilename = os.path.join(statedir, 'cert.key')
    certKey = None
    if 'false' == str(certConfig.get('keyrenew', 'true')).lower():
        certKey = _loadKey(certKeyFilename)
    if certKey is None or keysize != certKey.key_size:
        certKey = _createKey(keysize)
    csrPem = crypto_util.make_csr(_privatePem(certKey), domainList)

    acmeClient = _connect(ca, certConfig['email'], jwk, certConfig)
    finalized = _retryRateLimited(lambda: _issue(
        acmeClient, jwk, csrPem, domainAccessTable, int(certConfig.get('waitsec', 9))))

    _saveKey(certKeyFilename, certKey)
    result = _saveCert(os.path.join(statedir, 'certs', domainDirName(domainList[0])), finalized.fullchain_pem, certKey)
    result.update({'domain': domainList[0], 'san': list(domainList)})
    with open(issuedFilename, 'w') as f:
        json.dump({'request': request, 'result': result}, f)
    certState.registerResult(result)
    certState.setOpStateDone()


def _saveCert(certdir, fullchainPem, certKey):
    """Write timestamped files with stable symlink names, the symlinks are
    resolved when the files are deployed."""
    makeDir(certdir)
    certPem, chainPem = _splitFullchain(fullchainPem)
    timestamp = str(int(time.time()))
    result = {'timestamp': timestamp}
    for resultKey, stem, content in [('certfile', 'cert', certPem.encode()),
                                     ('fullchainfile', 'fullchain', fullchainPem.encode()),
                                     ('chainfile', 'chain', chainPem.encode()),
                                     ('keyfile', 'privkey', _privatePem(certKey))]:
        timestampedName = '{}-{}.pem'.format(stem, timestamp)
        timestampedPath = os.path.join(certdir, timestampedName)
        with openPrivate(timestampedPath) if 'keyfile' == resultKey else open(timestampedPath, 'wb') as f:
            f.write(content)
        linkPath = os.path.join(certdir, stem + '.pem')
        if os.path.lexists(linkPath):
            os.remove(linkPath)
        os.symlink(timestampedName, linkPath)
        result[resultKey] = linkPath
    return result
