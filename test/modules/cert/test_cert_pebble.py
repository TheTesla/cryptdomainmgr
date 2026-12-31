#!/usr/bin/env python3
# -*- encoding: UTF8 -*-

#######################################################################
#
#    Copyright (c) 2026 Stefan Helmert <stefan.helmert@t-online.de>
#
#######################################################################

# Local end-to-end tests for the certificate handlers using the pebble
# ACME test server (https://github.com/letsencrypt/pebble).
#
# No internet access and no DNS provider credentials are needed:
# - certificates are issued by pebble (PEBBLE_VA_ALWAYS_VALID=1, the
#   dns-01 challenge is answered via the mock domain handler, pebble
#   does not verify it)
# - DNS updates go to the file-backed mock domain handler
#
# The pebble binary is looked up in this order:
#   1. PEBBLE_BIN environment variable
#   2. PATH
#   3. ~/.local/bin/pebble
# build: go install github.com/letsencrypt/pebble/v2/cmd/pebble@latest
# If pebble is not found, the tests are skipped.

import unittest
import json
import os
import shutil
import socket
import subprocess as sp
import time

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from cryptdomainmgr.cdmcore import ManagedDomain
from test.modules.service.test_handlermailcow import MailcowTestCase
from test.test_config import testdomain, testcertemail
from test.modules.complextests.test_certtlsa import tlsaFromCertFile
from cryptdomainmgr.modules.common.cdmprochelper import runCmd

tmpdir = "/tmp/test_cryptdomainmgr_pebble"
mockstore = os.path.join(tmpdir, "mockdns.json")
serverdir = "/tmp/test_cryptdomainmgr_pebble_server"

certname = "fullchain.pem"


def findPebble():
    cand = os.environ.get('PEBBLE_BIN')
    if cand and os.path.isfile(cand):
        return cand
    which = shutil.which('pebble')
    if which:
        return which
    home = os.path.join(os.path.expanduser('~'), '.local', 'bin', 'pebble')
    if os.path.isfile(home):
        return home
    return None


def freePort():
    s = socket.socket()
    s.bind(('127.0.0.1', 0))
    port = s.getsockname()[1]
    s.close()
    return port


class TestCertPebble(unittest.TestCase):

    pebbleProc = None
    acmeURL = None
    caFile = None

    @classmethod
    def setUpClass(cls):
        pebbleBin = findPebble()
        if pebbleBin is None:
            raise unittest.SkipTest("pebble binary not found (set PEBBLE_BIN or install to ~/.local/bin)")
        shutil.rmtree(serverdir, ignore_errors=True)
        os.makedirs(serverdir, exist_ok=True)
        cls.caFile = os.path.join(serverdir, "wfe-cert.pem")
        keyFile = os.path.join(serverdir, "wfe-key.pem")
        sp.check_call(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-keyout", keyFile, "-out", cls.caFile,
                       "-days", "2", "-nodes", "-subj", "/CN=localhost",
                       "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1"],
                      stdout=sp.DEVNULL, stderr=sp.DEVNULL)
        port = freePort()
        config = {"pebble": {
            "listenAddress": "127.0.0.1:{}".format(port),
            "certificate": cls.caFile,
            "privateKey": keyFile,
            "httpPort": freePort(),
            "tlsPort": freePort(),
            "externalAccountBindingRequired": False,
            "domainBlocklist": [],
            "retryAfter": {"authz": 3, "order": 5}}}
        configFile = os.path.join(serverdir, "pebble-config.json")
        with open(configFile, "w") as f:
            json.dump(config, f)
        logFile = open(os.path.join(serverdir, "pebble.log"), "w")
        env = dict(os.environ, PEBBLE_VA_ALWAYS_VALID="1", PEBBLE_WFE_NONCEREJECT="0")
        cls.pebbleProc = sp.Popen([pebbleBin, "-config", configFile], env=env, stdout=logFile, stderr=sp.STDOUT)
        cls.acmeURL = "https://localhost:{}".format(port)
        deadline = time.time() + 20
        lastError = None
        while time.time() < deadline:
            if cls.pebbleProc.poll() is not None:
                raise RuntimeError("pebble exited early, log: {}".format(os.path.join(serverdir, "pebble.log")))
            try:
                sp.check_call(["curl", "-s", "-m", "2", "--cacert", cls.caFile, "-o", "/dev/null", cls.acmeURL + "/dir"],
                              stdout=sp.DEVNULL, stderr=sp.DEVNULL)
                return
            except sp.CalledProcessError as e:
                lastError = e
                time.sleep(0.3)
        raise RuntimeError("pebble did not become ready ({}), log: {}".format(lastError, os.path.join(serverdir, "pebble.log")))

    @classmethod
    def tearDownClass(cls):
        if cls.pebbleProc is not None:
            cls.pebbleProc.terminate()
            try:
                cls.pebbleProc.wait(timeout=5)
            except sp.TimeoutExpired:
                cls.pebbleProc.kill()
                cls.pebbleProc.wait()

    def setUp(self):
        shutil.rmtree(tmpdir, ignore_errors=True)

    def cdmCmd(self, handler, phase, domainEntries, certEntries):
        content = "  ".join([
            "[cdm]", "statedir=" + tmpdir,
            "[domain]", "handler=mock", "mockstore=" + mockstore,
            "[domain:" + testdomain + "]"] + domainEntries + [
            "[cert]", "handler=" + handler, "email=" + testcertemail, "keysize=2048", "waitsec=1",
            "ca=" + self.acmeURL + "/dir", "caroot=" + self.caFile] + certEntries)
        return "python3 -m cryptdomainmgr --{} --config-content '{}' 2>&1".format(phase, content)

    def runHandler(self, handler, subtestPrefix):
        dest = os.path.join(tmpdir, "ssl")
        certSection = ["[cert:mycert]", "destination=" + dest]
        stdout = runCmd(self.cdmCmd(handler, "prepare",
                                    ["cert=mycert", "tlsa.tcp.443=auto:3:1:1"], certSection))

        certFile = os.path.join(tmpdir, "modules", "cert", "mycert", "certs", testdomain, certname)
        with self.subTest(subtestPrefix + ": check cert file is created in tmp"):
            self.assertTrue(os.path.isfile(certFile))
        tlsa311 = tlsaFromCertFile(certFile, 3, 1, 1)
        with self.subTest(subtestPrefix + ": check add tlsa 3 1 1"):
            self.assertRegex(stdout, ".*add.*new.*_443._tcp.{}.*3 1 1 {}.*".format(testdomain, tlsa311))

        runCmd(self.cdmCmd(handler, "rollover",
                           ["cert=mycert", "tlsa.tcp.443=auto:3:1:1"], certSection))
        with self.subTest(subtestPrefix + ": check cert file is copied to destination"):
            self.assertTrue(os.path.isfile(os.path.join(dest, testdomain, certname)))
        for keyFile in [os.path.join(os.path.dirname(certFile), "privkey.pem"), os.path.join(dest, testdomain, "privkey.pem")]:
            with self.subTest(subtestPrefix + ": check private key is readable by the owner only", keyFile=keyFile):
                self.assertEqual("0o600", oct(os.stat(keyFile).st_mode & 0o777))

        runCmd(self.cdmCmd(handler, "cleanup",
                           ["cert=mycert", "tlsa.tcp.443=auto:3:1:1"], certSection))
        with self.subTest(subtestPrefix + ": check current cert is not deleted"):
            self.assertTrue(os.path.isfile(certFile))

    def testHandlerAcmePebbleCreateCert(self):
        self.runHandler("acme", "acme")

    def testUnknownHandlerFallsBackToAcme(self):
        # the bundled dehydrated was removed: configurations with unknown
        # handler names are served by the acme handler
        self.runHandler("dehydrated/pebble", "fallback(dehydrated)")

    def testUnknownHandlerNameFallsBackToAcme(self):
        self.runHandler("nonexistenthandler", "fallback(nonexistenthandler)")

    def certAndKey(self, name=testdomain):
        directory = os.path.join(tmpdir, "modules", "cert", "mycert", "certs", name)
        rv = []
        for filename in ["cert.pem", "privkey.pem"]:
            with open(os.path.join(directory, filename)) as f:
                rv.append(f.read())
        return rv

    def testRenewal(self):
        prepare = lambda *entries: runCmd(self.cdmCmd("acme", "prepare", ["cert=mycert"], ["[cert:mycert]"] + list(entries)))
        prepare()
        first = self.certAndKey()
        prepare()
        with self.subTest("a valid certificate is reused"):
            self.assertEqual(first, self.certAndKey())
        prepare("extraflags=-x")
        second = self.certAndKey()
        with self.subTest("forced renewal creates certificate and key"):
            self.assertNotEqual(first[0], second[0])
            self.assertNotEqual(first[1], second[1])
        prepare("extraflags=-x", "keyrenew=false")
        third = self.certAndKey()
        with self.subTest("keyrenew=false keeps the key"):
            self.assertNotEqual(second[0], third[0])
            self.assertEqual(second[1], third[1])

    def testWildcard(self):
        dest = os.path.join(tmpdir, "ssl")
        domains = ["cert=mycert", "[domain:*." + testdomain + "]", "cert=mycert"]
        for phase in ["prepare", "rollover", "cleanup"]:
            runCmd(self.cdmCmd("acme", phase, domains, ["[cert:mycert]", "destination=" + dest]))
        self.assertEqual({testdomain, "_wildcard." + testdomain}, set(os.listdir(dest)))

    def testMailcowExample(self):
        """All phases of exampleconf/example_mailcow.conf"""
        mailcow = MailcowTestCase()
        self.addCleanup(mailcow.doCleanups)
        mailcow.setUp()
        with open(os.path.join('exampleconf', 'example_mailcow.conf')) as f:
            content = f.read()
        for old, new in [('handler=dnsuptools/inwx', 'handler=mock\nmockstore=' + mockstore),
                         ('mininterval=172800', 'mininterval=0'),
                         ('/var/lib/cryptdomainmgr', tmpdir),
                         ('/opt/mailcow-dockerized', mailcow.mailcowdir + '\napiurl=' + mailcow.apiurl),
                         ('handler=acme', 'handler=acme\nwaitsec=1\nca={}/dir\ncaroot={}'.format(self.acmeURL, self.caFile))]:
            self.assertIn(old, content)
            content = content.replace(old, new)
        for phase in ['update', 'prepare', 'rollover', 'cleanup']:
            ManagedDomain().run([], phase, content)

        with open(os.path.join(mailcow.ssldir, 'cert.pem')) as f:
            chain = x509.load_pem_x509_certificates(f.read().encode())
        with self.subTest("certificate with chain for all names of the server"):
            self.assertLess(1, len(chain))
            names = chain[0].extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
            self.assertEqual({'mail.example.org', 'autodiscover.example.org', 'autoconfig.example.org'}, set(names))
        with self.subTest("key belongs to the certificate"), open(os.path.join(mailcow.ssldir, 'key.pem')) as f:
            key = serialization.load_pem_private_key(f.read().encode(), None)
            self.assertEqual(chain[0].public_key(), key.public_key())
        with open(mockstore) as f:
            dns = f.read()
        with self.subTest("dkim key"):
            self.assertEqual({'example.org'}, set(mailcow.server.keys))
            self.assertIn(mailcow.server.keys['example.org'][0], dns)
        with self.subTest("TLSA record of the certificate"):
            self.assertIn(tlsaFromCertFile(os.path.join(mailcow.ssldir, 'cert.pem'), 3, 1, 1), dns)
        mailcow.containers['postfix-mailcow'].restart.assert_called_once()
