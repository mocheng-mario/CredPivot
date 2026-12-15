#!/usr/bin/env python3
"""No SDK, network, GUI, vault, or persistent signal changes are required."""
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import unittest

WRAPPER = str(Path(__file__).with_name('run-test-command.py'))


@unittest.skipUnless(os.name == 'posix', 'POSIX signal inheritance regression')
class TestCommandSignals(unittest.TestCase):
    def launch(self, arguments):
        # Emulate the automation launcher in a child, not in the test process.
        launcher = (
            'import os,signal,sys; '
            'signal.signal(signal.SIGTERM, signal.SIG_IGN); '
            'signal.signal(signal.SIGUSR1, signal.SIG_IGN); '
            'signal.pthread_sigmask(signal.SIG_BLOCK,{signal.SIGTERM,signal.SIGUSR1}); '
            'os.execv(sys.executable, [sys.executable, *sys.argv[1:]])'
        )
        return subprocess.run([sys.executable, '-c', launcher, WRAPPER, *arguments],
                              capture_output=True, text=True, timeout=10)

    def test_term_restored_other_signals_unchanged_and_arguments_forwarded(self):
        child = (
            'import json,os,signal,sys; '
            'mask=signal.pthread_sigmask(signal.SIG_BLOCK,[]); '
            'print(json.dumps([signal.getsignal(signal.SIGTERM)==signal.SIG_DFL, '
            'signal.SIGTERM not in mask, signal.getsignal(signal.SIGUSR1)==signal.SIG_IGN, '
            'signal.SIGUSR1 in mask, sys.argv[1:], os.getcwd()]))'
        )
        with tempfile.TemporaryDirectory() as directory:
            result = self.launch(['--cwd', directory, sys.executable, '-c', child, 'one argument', '--no-pub'])
            self.assertEqual(result.returncode, 0, result.stderr)
            values = json.loads(result.stdout)
            self.assertEqual(values[:5], [True, True, True, True, ['one argument', '--no-pub']])
            self.assertEqual(Path(values[5]).resolve(), Path(directory).resolve())

    def test_actual_failure_is_not_changed_by_success_text(self):
        result = self.launch([sys.executable, '-c', 'import sys; print("All tests passed!"); sys.exit(7)'])
        self.assertEqual(result.returncode, 7)

    def test_term_reaches_only_the_synthetic_child_and_is_not_swallowed(self):
        result = self.launch([sys.executable, '-c', 'import os,signal; os.kill(os.getpid(),signal.SIGTERM)'])
        self.assertEqual(result.returncode, -signal.SIGTERM)

    def test_missing_command_is_an_error(self):
        self.assertEqual(self.launch([]).returncode, 2)
        self.assertEqual(self.launch(['/nonexistent/credpivot-test-fixture']).returncode, 127)


if __name__ == '__main__':
    unittest.main()
