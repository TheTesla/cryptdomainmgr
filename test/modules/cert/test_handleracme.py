#!/usr/bin/env python3
# -*- encoding: UTF8 -*-

#######################################################################
#
#    Copyright (c) 2026 Stefan Helmert <stefan.helmert@t-online.de>
#
#######################################################################

# offline tests of the acme handler: renewal decision, rate limits, challenges

import datetime
import json
import os
import tempfile
import unittest
from unittest import mock

from acme import errors, messages
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from cryptdomainmgr.cdmstatehandler import StateHandler
from cryptdomainmgr.modules.cert import handleracme
from cryptdomainmgr.modules.domain import handlermock

CA = 'https://ca.example/dir'


class TestRenewal(unittest.TestCase):

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.statedir = tmp.name
        self.config = {'handler': 'acme', 'email': 'x@example.org', 'ca': CA, 'keysize': 2048, 'extraflags': []}

    def issue(self, validDays, lifetimeDays=90):
        """Leave the files of a previously issued certificate."""
        key = ec.generate_private_key(ec.SECP256R1())
        end = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=validDays, hours=1)
        name = x509.Name([])
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
                .serial_number(1).not_valid_before(end - datetime.timedelta(days=lifetimeDays)).not_valid_after(end)
                .sign(key, hashes.SHA256()))
        self.result = {'san': ['example.org']}
        for k in ['certfile', 'fullchainfile', 'chainfile', 'keyfile']:
            self.result[k] = os.path.join(self.statedir, k)
            with open(self.result[k], 'wb') as f:
                f.write(cert.public_bytes(serialization.Encoding.PEM))
        with open(os.path.join(self.statedir, 'issued.json'), 'w') as f:
            json.dump({'request': {'ca': CA, 'keysize': 2048, 'domains': ['example.org']}, 'result': self.result}, f)

    def isRequested(self, domains=('example.org',), **config):
        """Whether prepare contacts the CA."""
        state = StateHandler()
        with mock.patch.object(handleracme, '_connect', side_effect=ConnectionError):
            try:
                handleracme.prepare(dict(self.config, **config), state, self.statedir, list(domains), {})
            except ConnectionError:
                return True
        self.assertTrue(state.isDone())
        self.assertEqual(self.result, state.result)
        return False

    def testFirstCertificateIsRequested(self):
        self.assertTrue(self.isRequested())

    def testValidCertificateIsReused(self):
        self.issue(31)
        self.assertFalse(self.isRequested())

    def testRenewedInLastThirdOfLifetime(self):
        self.issue(29)
        self.assertTrue(self.isRequested())

    def testShortLivedCertificate(self):
        self.issue(16, lifetimeDays=45)
        self.assertFalse(self.isRequested())

    def testRenewdaysIsConfigurable(self):
        self.issue(50)
        self.assertTrue(self.isRequested(renewdays='60'))
        self.assertFalse(self.isRequested(renewdays='40'))

    def testForcedByExtraflags(self):
        self.issue(80)
        self.assertTrue(self.isRequested(extraflags=['-x']))
        self.assertTrue(self.isRequested(extraflags=['--force']))

    def testChangedRequestIsRenewed(self):
        self.issue(80)
        self.assertTrue(self.isRequested(domains=['example.org', 'www.example.org']))
        self.assertTrue(self.isRequested(ca='https://other.example/dir'))
        self.assertTrue(self.isRequested(keysize=4096))

    def testMissingFileIsRenewed(self):
        self.issue(80)
        os.remove(self.result['keyfile'])
        self.assertTrue(self.isRequested())


class TestRateLimit(unittest.TestCase):

    def testWaitsAndRetries(self):
        request = mock.Mock(side_effect=[messages.Error.with_code('rateLimited'), messages.Error.with_code('rateLimited'), 'order'])
        with mock.patch.object(handleracme.time, 'sleep') as sleep:
            self.assertEqual('order', handleracme._retryRateLimited(request))
        self.assertEqual([mock.call(t) for t in handleracme.RATELIMIT_WAITS[:2]], sleep.call_args_list)

    def testGivesUp(self):
        request = mock.Mock(side_effect=messages.Error.with_code('rateLimited'))
        with mock.patch.object(handleracme.time, 'sleep'):
            with self.assertRaises(messages.Error):
                handleracme._retryRateLimited(request)
        self.assertEqual(len(handleracme.RATELIMIT_WAITS) + 1, request.call_count)

    def testOtherErrorsAreNotRetried(self):
        request = mock.Mock(side_effect=messages.Error.with_code('unauthorized'))
        with self.assertRaises(messages.Error):
            handleracme._retryRateLimited(request)
        self.assertEqual(1, request.call_count)


class TestValidationRetry(unittest.TestCase):

    def testFailedValidationIsRepeatedWithLongerWait(self):
        for waitsec, waits in [(9, [9, 27, 81, 243]), (0, [0, 0, 0, 0])]:
            with self.subTest(waitsec=waitsec):
                with mock.patch.object(handleracme, '_order', side_effect=errors.ValidationError([])) as order:
                    with self.assertRaises(errors.ValidationError):
                        handleracme._issue(None, None, None, None, waitsec)
                self.assertEqual(waits, [c.args[-1] for c in order.call_args_list])


class TestChallengeRecords(unittest.TestCase):

    def testSeveralTokensOfOneName(self):
        # example.org and *.example.org are validated by the same record name
        with tempfile.TemporaryDirectory() as tmpdir:
            table = {'*.example.org': {'handler': 'mock', 'mockstore': os.path.join(tmpdir, 'dns.json')}}
            records = lambda: sorted((r['name'], r['content']) for r in handlermock.mkDNSup(table['*.example.org']).handler.records)
            handleracme._updateDomainRecord(table, 'example.org', ['token1', 'token2'])
            self.assertEqual([('_acme-challenge.example.org', 'token1'), ('_acme-challenge.example.org', 'token2')], records())
            handleracme._updateDomainRecord(table, 'example.org', '')
            self.assertEqual([], records())


if __name__ == '__main__':
    unittest.main()
