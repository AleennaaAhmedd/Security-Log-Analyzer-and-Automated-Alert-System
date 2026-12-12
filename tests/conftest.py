# conftest.py - pytest runs this file first.
# It lets the tests import the modules that are inside the src/ folder.

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))