#!/usr/bin/env python3
# -*- encoding: UTF8 -*-

#######################################################################
#
#    Copyright (c) 2026 Stefan Helmert <stefan.helmert@t-online.de>
#
#######################################################################


# schedule of the docker entrypoint, cryptdomainmgr and sleep are stubs

import os
import subprocess as sp
import tempfile
import unittest

ENTRYPOINT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'entrypoint.sh')
FIRST = ['cdm --update', 'cdm --prepare', 'cdm --rollover', 'cdm --cleanup']


class TestEntrypoint(unittest.TestCase):

    def calls(self, *args, stopAfter, config='[cdm]\n', **env):
        """Commands executed until the given number of calls is reached."""
        with tempfile.TemporaryDirectory() as tmpdir:
            logfile = os.path.join(tmpdir, 'log')
            for name, line in [('cryptdomainmgr', 'cdm $1 ${3:+with:$4}'), ('sleep', 'sleep $1')]:
                filename = os.path.join(tmpdir, name)
                with open(filename, 'w') as f:
                    f.write('#!/bin/bash\necho {} >> {}\n[ $(wc -l < {}) -lt {} ]\n'.format(line, logfile, logfile, stopAfter))
                os.chmod(filename, 0o755)
            confdir = os.path.join(tmpdir, 'conf')
            os.mkdir(confdir)
            with open(os.path.join(confdir, 'cdm.conf'), 'w') as f:
                f.write(config)
            env = dict(os.environ, PATH=tmpdir + ':' + os.environ['PATH'], CDM_CONFIG_DIR=confdir, **env)
            proc = sp.run(['bash', ENTRYPOINT] + list(args), env=env, stdout=sp.DEVNULL, stderr=sp.PIPE, timeout=20)
            self.assertNotEqual(0, proc.returncode)  # a failure ends the loop
            with open(logfile) as f:
                return [line.strip() for line in f]

    def testPausesAfterEveryPhaseByDefault(self):
        pause = 'sleep 172800'
        self.assertEqual(FIRST + [pause, 'cdm --prepare', pause, 'cdm --rollover', pause, 'cdm --cleanup', pause, 'cdm --prepare'],
                         self.calls(stopAfter=12))

    def testPauseIsConfigurable(self):
        self.assertEqual(FIRST + ['sleep 60'], self.calls(stopAfter=5, CDM_PHASE_PAUSE='60'))

    def testPostwaitArgumentReplacesThePause(self):
        arg = '[cdm]    postwait=5'
        shown = 'with:[cdm] postwait=5'
        self.assertEqual(FIRST + ['cdm --prepare ' + shown, 'cdm --rollover ' + shown], self.calls(arg, stopAfter=6))

    def testPostwaitInConfigFileReplacesThePause(self):
        self.assertEqual(FIRST + ['cdm --prepare'], self.calls(stopAfter=5, config='[cdm]\npostwait = 5\n'))


if __name__ == '__main__':
    unittest.main()
