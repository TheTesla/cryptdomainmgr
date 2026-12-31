#!/usr/bin/env python3
# -*- encoding: UTF8 -*-

#######################################################################
#
#    Copyright (c) 2026 Stefan Helmert <stefan.helmert@t-online.de>
#
#######################################################################

# deployment and cleanup of certificate files, offline

import os
import tempfile
import unittest

from cryptdomainmgr.cdmstatehandler import StateHandler
from cryptdomainmgr.modules.cert.main import copyCert, delOldCert

FILES = {'certfile': 'cert', 'fullchainfile': 'fullchain', 'chainfile': 'chain', 'keyfile': 'privkey'}
CURRENT = {'cert.pem', 'fullchain.pem', 'chain.pem', 'privkey.pem'}


class TestCertFiles(unittest.TestCase):

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dest = os.path.join(tmp.name, 'dest')
        self.staging = os.path.join(tmp.name, 'staging')
        self.touch(self.staging, *[stem + '-200.pem' for stem in FILES.values()])
        result = {'san': ['example.org']}
        for key, stem in FILES.items():
            result[key] = os.path.join(self.staging, stem + '.pem')
            os.symlink(stem + '-200.pem', result[key])
        self.certState = StateHandler()
        self.certState.registerResult(result)

    def touch(self, directory, *names):
        os.makedirs(directory, exist_ok=True)
        for name in names:
            open(os.path.join(directory, name), 'w').close()

    def testCleanupRemovesOutdatedStagingFiles(self):
        self.touch(self.staging, 'cert-100.pem', 'cert-100.csr', 'privkey-100.pem', 'chain-100.pem', 'fullchain-100.pem')
        delOldCert({'destination': self.dest}, self.certState)
        self.assertEqual(CURRENT | {stem + '-200.pem' for stem in FILES.values()}, set(os.listdir(self.staging)))

    def testCleanupRemovesOutdatedFilesAtDestination(self):
        # deployed by old versions which copied the timestamped files
        directory = os.path.join(self.dest, 'example.org')
        self.touch(directory, 'cert.pem', 'privkey-100.pem')
        delOldCert({'destination': self.dest}, self.certState)
        self.assertEqual({'cert.pem'}, set(os.listdir(directory)))

    def testCleanupKeepsForeignFiles(self):
        directory = os.path.join(self.dest, 'example.org')
        foreign = {'dhparam.pem', 'my-100.pem', 'cert-old.pem', 'README'}
        self.touch(directory, *foreign)
        delOldCert({'destination': self.dest}, self.certState)
        self.assertEqual(foreign, set(os.listdir(directory)))

    def testDestinationIsOptional(self):
        # the certificate is pulled by a service (certdestination)
        copyCert({}, self.certState)
        self.touch(self.staging, 'cert-100.pem')
        delOldCert({}, self.certState)
        self.assertNotIn('cert-100.pem', os.listdir(self.staging))


if __name__ == '__main__':
    unittest.main()
