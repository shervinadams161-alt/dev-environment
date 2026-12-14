"""SELF infrastructure package.

Layering rule (enforced by convention and by `tests/unit/test_layering.py`):

    api  ->  orchestration / workspace_manager  ->  execution_runtime  ->  core
    storage / monitoring / security / networking  ->  core only

Nothing below `api` may import `api`; `core` imports nothing from this package.
"""

__version__ = "1.0.0"

#: Every runtime artifact lives under this repository-relative directory.
STATE_DIRNAME = "var"
