"""
Check that the release tag matches the version in version.py, tests/test_load.py and pyproject.toml.

Usage: python scripts/version-check.py v0.1.0
"""

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

SOURCES = (
    ('version.py', ROOT / 'netbox_firewall_manager' / 'version.py', r'__version__\s*=\s*["\']([^"\']+)["\']'),
    ('test_load.py', ROOT / 'netbox_firewall_manager' / 'tests' / 'test_load.py',
     r'__version__\s*==\s*["\']([^"\']+)["\']'),
    ('pyproject.toml', ROOT / 'pyproject.toml', r'^version\s*=\s*["\']([^"\']+)["\']'),
)

tag = sys.argv[1]
tag_version = tag.removeprefix('v')

versions = {}
for label, path, pattern in SOURCES:
    match = re.search(pattern, path.read_text(), re.MULTILINE)
    if not match:
        sys.exit(f'Could not find the version in {label}')
    versions[label] = match.group(1)

print(f'{"Git tag":>15}: {tag}')
for label, version in versions.items():
    print(f'{label:>15}: {version}')
print()

if any(version != tag_version for version in versions.values()):
    sys.exit('Update the version string in all files before the release')

print('Versions OK')
