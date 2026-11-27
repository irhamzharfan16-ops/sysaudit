"""Importing this package registers every check in models.REGISTRY."""

from . import ssh_checks, accounts, filesystem, kernel, network, logging_patch  # noqa: F401
from . import windows_checks  # noqa: F401
