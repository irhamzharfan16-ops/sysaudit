#!/usr/bin/env python3
"""Convenience launcher: python3 sysaudit.py [options]"""

import sys

from sysaudit.cli import main

if __name__ == "__main__":
    sys.exit(main())
