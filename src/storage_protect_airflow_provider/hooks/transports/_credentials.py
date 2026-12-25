# Copyright 2026 storage-protect-airflow-provider contributors
# SPDX-License-Identifier: Apache-2.0
"""Short-lived private file for the ``dsmadmc -CREDENTIALSFILE`` option."""

from __future__ import annotations

import contextlib
import logging
import os
import shutil
import stat
import sys
import tempfile
import time
from collections.abc import Iterator
from pathlib import Path

if sys.platform != "win32":
    import fcntl

log = logging.getLogger(__name__)

_DIRECTORY_PREFIX = "sp-airflow-cred-"
# A directory this young may belong to a process that has not locked it yet.
_ORPHAN_MIN_AGE_SECONDS = 60.0


def _base_directory() -> Path:
    """Prefer a memory-backed file system, so the password never reaches a disk."""
    shared_memory = Path("/dev/shm")  # noqa: S108
    if shared_memory.is_dir() and os.access(shared_memory, os.W_OK | os.X_OK):
        return shared_memory
    return Path(tempfile.gettempdir())


def _lock(directory: Path) -> int | None:
    """Lock a directory for the lifetime of this process; return None if it is in use.

    The kernel releases the lock even after SIGKILL, and unlike a process ID it also works
    for containers that share the file system.
    """
    if sys.platform != "win32":
        descriptor = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            os.close(descriptor)
            return None
        return descriptor
    return None


def remove_orphans(base: Path) -> None:
    """Remove directories left behind by killed workers of the same user."""
    if sys.platform == "win32":
        return
    for directory in base.glob(f"{_DIRECTORY_PREFIX}*"):
        with contextlib.suppress(OSError):
            info = directory.lstat()
            if (
                not stat.S_ISDIR(info.st_mode)
                or info.st_uid != os.getuid()
                or time.time() - info.st_mtime < _ORPHAN_MIN_AGE_SECONDS
            ):
                continue
            descriptor = _lock(directory)
            if descriptor is None:
                continue
            try:
                shutil.rmtree(directory)
            finally:
                os.close(descriptor)


@contextlib.contextmanager
def credentials_file(admin_id: str, password: str) -> Iterator[Path]:
    """Yield a ``0600`` file in a ``0700`` directory; both are removed afterwards."""
    base = _base_directory()
    remove_orphans(base)
    directory = Path(tempfile.mkdtemp(prefix=_DIRECTORY_PREFIX, dir=base))
    descriptor: int | None = None
    try:
        descriptor = _lock(directory)
        path = directory / "credentials"
        # No trailing line break: the client documentation forbids extra characters.
        content = f"{admin_id}\n{password}".encode()
        with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as file:
            file.write(content)
        yield path
    finally:
        try:
            shutil.rmtree(directory)
        except OSError:
            log.warning("Could not remove the temporary credentials directory %s.", directory)
        if descriptor is not None:
            os.close(descriptor)
