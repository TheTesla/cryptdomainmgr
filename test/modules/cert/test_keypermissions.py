#!/usr/bin/env python3
# -*- encoding: UTF8 -*-

#######################################################################
#
#    Copyright (c) 2026 Stefan Helmert <stefan.helmert@t-online.de>
#
#######################################################################

# Every deployed copy of a private key must be readable by its owner only,
# regardless of the umask, the mode of the source file and the mode of a
# file already present at the destination.

import os
import stat
import tempfile
import unittest
from unittest import mock

from cryptdomainmgr.cdmstatehandler import StateHandler
from cryptdomainmgr.modules.cert.main import copyCert
from cryptdomainmgr.modules.common.cdmcertpull import pullCerts
from cryptdomainmgr.modules.service import handlertraefik

FILES = {'certfile': 'cert.pem', 'fullchainfile': 'fullchain.pem', 'chainfile': 'chain.pem', 'keyfile': 'privkey.pem'}


class TestKeyPermissions(unittest.TestCase):

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.addCleanup(os.umask, os.umask(0o022))
        self.dest = os.path.join(tmp.name, 'dest')
        staging = os.path.join(tmp.name, 'staging')
        os.makedirs(staging)
        result = {'san': ['example.org']}
        for key, name in FILES.items():
            with open(os.path.join(staging, 'v1-' + name), 'w') as f:
                f.write('content of ' + name)
            os.symlink('v1-' + name, os.path.join(staging, name))
            result[key] = os.path.join(staging, name)
        self.state = StateHandler()
        self.certState = self.state.getSubstate('cert').getSubstate('mycert')
        self.certState.registerResult(result)
        self.certState.setOpStateDone()

    def placeReadableKey(self, *path):
        filename = os.path.join(self.dest, *path)
        os.makedirs(os.path.dirname(filename))
        with open(filename, 'w') as f:
            f.write('a previous key which is longer than the new one')
        os.chmod(filename, 0o644)

    def assertDeployed(self, keyPath, certPath):
        key, cert = os.path.join(self.dest, *keyPath), os.path.join(self.dest, *certPath)
        self.assertEqual('0o600', oct(stat.S_IMODE(os.stat(key).st_mode)))
        self.assertEqual('0o644', oct(stat.S_IMODE(os.stat(cert).st_mode)))
        with open(key) as f:
            self.assertEqual('content of privkey.pem', f.read())

    def testCertDeployment(self):
        copyCert({'destination': self.dest}, self.certState)
        self.assertDeployed(['example.org', 'privkey.pem'], ['example.org', 'cert.pem'])

    def testCertDeploymentOverReadableKey(self):
        self.placeReadableKey('example.org', 'privkey.pem')
        copyCert({'destination': self.dest}, self.certState)
        self.assertDeployed(['example.org', 'privkey.pem'], ['example.org', 'cert.pem'])

    def testCertPullOverReadableKey(self):
        self.placeReadableKey('example.org', 'privkey.pem')
        pullCerts({'certdestination': self.dest, 'cert': ['mycert']}, self.state)
        self.assertDeployed(['example.org', 'privkey.pem'], ['example.org', 'cert.pem'])

    def testTraefikOverReadableKey(self):
        self.placeReadableKey('certs', 'mycert', 'key.pem')
        container = mock.Mock(attrs={'Name': '/traefik', 'Args': ['--providers.file.directory=/configuration']})
        config = dict(handlertraefik.defaultConfig, container='traefik', cert=['mycert'])
        # only the docker daemon access is replaced
        with mock.patch.object(handlertraefik.docker, 'DockerClient') as client, \
                mock.patch.object(handlertraefik.dch, 'dockerPathMap', return_value=[self.dest]):
            client.return_value.containers.list.return_value = [container]
            handlertraefik.rollover(config, StateHandler(), self.state)
        self.assertDeployed(['certs', 'mycert', 'key.pem'], ['certs', 'mycert', 'cert.pem'])


if __name__ == '__main__':
    unittest.main()
