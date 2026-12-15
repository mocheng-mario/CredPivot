#!/usr/bin/env python3
"""Run a test command with normal SIGTERM semantics, preserving its exit code.

Some automation launchers pass SIGTERM=SIG_IGN and a blocked SIGTERM to children.
Flutter/Dart then cannot shut down their own compiler processes. Reset only this
process's SIGTERM before exec; do not kill tests, parse success text, or change
SDK files, the parent launcher, other signals, timeouts, or test selection.
"""
import argparse
import os
import signal
import sys


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--cwd', help='Working directory for the test command')
    parser.add_argument('command', nargs=argparse.REMAINDER)
    args = parser.parse_args()
    if not args.command:
        parser.error('a test command is required')
    if os.name == 'posix':
        signal.signal(signal.SIGTERM, signal.SIG_DFL)
        signal.pthread_sigmask(signal.SIG_UNBLOCK, {signal.SIGTERM})
    try:
        if args.cwd:
            os.chdir(args.cwd)
        os.execvp(args.command[0], args.command)
    except OSError as error:
        print(f'Cannot start test command: {error}', file=sys.stderr)
        return 127 if isinstance(error, FileNotFoundError) else 126


if __name__ == '__main__':
    sys.exit(main())
