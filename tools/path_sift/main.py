#!/usr/bin/env python3
"""main.py – PathSift entry point."""
import sys, os
sys.path.insert(0, os.path.dirname(__file__))
from cli.main import cli
if __name__ == "__main__":
    cli()
