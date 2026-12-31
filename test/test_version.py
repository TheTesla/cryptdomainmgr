#!/usr/bin/env python3
# -*- encoding: UTF8 -*-

#######################################################################
#
#    Copyright (c) 2026 Stefan Helmert <stefan.helmert@t-online.de>
#
#######################################################################

import importlib
import unittest
from importlib import metadata
from unittest import mock

import cryptdomainmgr


class TestVersion(unittest.TestCase):
    def tearDown(self):
        importlib.reload(cryptdomainmgr)

    def testVersionIsTakenFromTheInstalledPackage(self):
        with mock.patch.object(metadata, 'version', return_value='1.2.3') as version:
            importlib.reload(cryptdomainmgr)
        version.assert_called_once_with('cryptdomainmgr')
        self.assertEqual('1.2.3', cryptdomainmgr.__version__)

    def testNotInstalledCheckoutIsImportable(self):
        with mock.patch.object(metadata, 'version', side_effect=metadata.PackageNotFoundError):
            importlib.reload(cryptdomainmgr)
        self.assertEqual('0+unknown', cryptdomainmgr.__version__)


if __name__ == '__main__':
    unittest.main()
