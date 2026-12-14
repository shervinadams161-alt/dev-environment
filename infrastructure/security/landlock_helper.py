#!/usr/bin/env python3
"""Landlock enforcement helper — runs *inside* the sandbox chroot, before the payload.

Why this exists: the sandbox already gives the payload a private mount namespace with read-only system
trees, but a process that is root *inside* the mount namespace can still remount, and any process can
write to paths that happen to be writable.  Landlock adds a kernel-enforced, unprivileged, non-downgradable
rule set:

    handled rights  : all filesystem rights known to the running kernel
    allowed writes  : the project tree, /tmp, /run, /dev/shm, /dev/*, /home/dev, /usr/local
    everything else : read+execute only (no creation, no modification, no deletion, no truncation)

After ``landlock_restrict_self`` the process cannot regain these rights, cannot ptrace its way out, and
cannot pass them to children, because rules are inherited and only ever narrowed.

The helper is deliberately dependency-free (ctypes + syscalls) so it works in a minimal chroot, and it
degrades safely: if the kernel/LSM lacks Landlock, it logs to stderr and execs the payload anyway (the
namespace isolation still applies).  ``--require`` makes that a hard failure instead.

Usage (inside the sandbox):
    python3 /opt/self/landlock_apply.py --uid 1000 --gid 1000 -- <command> [args...]
"""

from __future__ import annotations

import ctypes
import ctypes.util
import os
import sys

# --- syscall numbers (x86_64) ---------------------------------------------------------------
SYS_LANDLOCK_CREATE_RULESET = 444
SYS_LANDLOCK_ADD_RULE = 445
SYS_LANDLOCK_RESTRICT_SELF = 446

LANDLOCK_CREATE_RULESET_VERSION = 1
LANDLOCK_RULE_PATH_BENEATH = 1

# Access-right bits (ABI v1..v4).
FS_EXECUTE = 1 << 0
FS_WRITE_FILE = 1 << 1
FS_READ_FILE = 1 << 2
FS_READ_DIR = 1 << 3
FS_REMOVE_DIR = 1 << 4
FS_REMOVE_FILE = 1 << 5
FS_MAKE_CHAR = 1 << 6
FS_MAKE_DIR = 1 << 7
FS_MAKE_REG = 1 << 8
FS_MAKE_SOCK = 1 << 9
FS_MAKE_FIFO = 1 << 10
FS_MAKE_BLOCK = 1 << 11
FS_MAKE_SYM = 1 << 12
FS_REFER = 1 << 13   # ABI 2
FS_TRUNCATE = 1 << 14  # ABI 3
FS_IOCTL_DEV = 1 << 15  # ABI 5

ABI_RIGHTS = {
    1: (1 << 13) - 1,
    2: (1 << 14) - 1,
    3: (1 << 15) - 1,
    4: (1 << 15) - 1,
    5: (1 << 16) - 1,
}

#: Everything a workload may legitimately create/modify.
WRITE_RIGHTS = (
    FS_WRITE_FILE | FS_MAKE_REG | FS_MAKE_DIR | FS_MAKE_SOCK | FS_MAKE_FIFO
    | FS_MAKE_SYM | FS_REMOVE_FILE | FS_REMOVE_DIR | FS_TRUNCATE | FS_REFER
)

#: Paths the payload may write to.  Everything else is read+execute only.
WRITABLE_PATHS = (
    "/workspace",
    "/tmp",
    "/run",
    "/dev/shm",
    "/home/dev",
    "/usr/local",
    "/dev",          # private directory containing only the fixed device nodes + tmpfs /dev/shm
)

#: Read+execute is granted for the whole filesystem (the mount namespace already restricts *what* is
#: visible); only write-shaped rights are narrowed.  Landlock unions the rights of every rule whose
#: path is an ancestor of the access, so "/" (read) plus "/workspace" (write) is exactly the intent.
READABLE_PATHS = ("/",)

READ_RIGHTS = FS_EXECUTE | FS_READ_FILE | FS_READ_DIR


class LandlockUnavailable(RuntimeError):
    pass


def _libc() -> ctypes.CDLL:
    name = ctypes.util.find_library("c") or "libc.so.6"
    return ctypes.CDLL(name, use_errno=True)


def landlock_abi_version() -> int:
    libc = _libc()
    rc = libc.syscall(
        ctypes.c_long(SYS_LANDLOCK_CREATE_RULESET),
        ctypes.c_void_p(None),
        ctypes.c_size_t(0),
        ctypes.c_uint32(LANDLOCK_CREATE_RULESET_VERSION),
    )
    if rc < 0:
        return 0
    return int(rc)


def apply_landlock(writable: tuple[str, ...] = WRITABLE_PATHS) -> int:
    """Apply the ruleset to the *current* process; returns the ABI version used."""
    version = landlock_abi_version()
    if version <= 0:
        raise LandlockUnavailable("Landlock is not supported by this kernel")

    handled = ABI_RIGHTS.get(min(version, 5), ABI_RIGHTS[5])
    libc = _libc()

    class RulesetAttr(ctypes.Structure):
        _fields_ = [("handled_access_fs", ctypes.c_uint64)]

    attr = RulesetAttr(handled_access_fs=handled)
    ruleset_fd = libc.syscall(
        ctypes.c_long(SYS_LANDLOCK_CREATE_RULESET),
        ctypes.byref(attr),
        ctypes.c_size_t(ctypes.sizeof(attr)),
        ctypes.c_uint32(0),
    )
    if ruleset_fd < 0:
        errno = ctypes.get_errno()
        raise LandlockUnavailable(f"landlock_create_ruleset failed: errno={errno}")

    class PathBeneathAttr(ctypes.Structure):
        _pack_ = 1
        _fields_ = [("allowed_access", ctypes.c_uint64), ("parent_fd", ctypes.c_int32)]

    PR_SET_NO_NEW_PRIVS = 38
    libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)

    def _add_rule(path: str, access: int) -> None:
        try:
            fd = os.open(path, os.O_PATH | os.O_CLOEXEC)
        except OSError:
            return  # path absent in this sandbox: nothing to grant
        try:
            rule = PathBeneathAttr(allowed_access=access, parent_fd=fd)
            rc = libc.syscall(
                ctypes.c_long(SYS_LANDLOCK_ADD_RULE),
                ctypes.c_int(ruleset_fd),
                ctypes.c_int(LANDLOCK_RULE_PATH_BENEATH),
                ctypes.byref(rule),
                ctypes.c_uint32(0),
            )
            if rc < 0:
                errno = ctypes.get_errno()
                if errno not in (17, 22):  # EEXIST / EINVAL (rights beyond this ABI)
                    raise LandlockUnavailable(f"landlock_add_rule({path}) failed: errno={errno}")
        finally:
            os.close(fd)

    # 1. Read+execute everywhere visible in this mount namespace.
    for path in READABLE_PATHS:
        _add_rule(path, READ_RIGHTS & handled)

    # 2. Write only where the workload legitimately writes.
    allowed_writes = WRITE_RIGHTS & handled
    for path in writable:
        _add_rule(path, allowed_writes)

    for path in ():  # placeholder to keep the diff minimal
        pass
    if False:
        pass

    rc = libc.syscall(
        ctypes.c_long(SYS_LANDLOCK_RESTRICT_SELF),
        ctypes.c_int(ruleset_fd),
        ctypes.c_uint32(0),
    )
    if rc < 0:
        errno = ctypes.get_errno()
        raise LandlockUnavailable(f"landlock_restrict_self failed: errno={errno}")
    os.close(ruleset_fd)
    return version


def _load_env_file(path: str) -> None:
    """Load ``export NAME=value`` lines into the current environment."""
    if not os.path.exists(path):
        return
    try:
        with open(path, "r", encoding="utf-8") as handle:
            for line in handle:
                line = line.strip()
                if not line.startswith("export "):
                    continue
                key, _, raw = line[len("export "):].partition("=")
                if not key:
                    continue
                value = raw
                if len(value) >= 2 and value[0] == "'" and value[-1] == "'":
                    value = value[1:-1].replace("'\\''", "'")
                os.environ.setdefault(key, value)
    except OSError as exc:  # pragma: no cover
        print(f"landlock_apply: cannot read {path}: {exc}", file=sys.stderr)


def main(argv: list[str]) -> int:
    uid, gid, require, cwd = 1000, 1000, False, None
    command: list[str] = []
    i = 1
    while i < len(argv):
        arg = argv[i]
        if arg == "--uid":
            i += 1
            uid = int(argv[i])
        elif arg == "--gid":
            i += 1
            gid = int(argv[i])
        elif arg == "--require":
            require = True
        elif arg == "--cwd":
            i += 1
            cwd = argv[i]
        elif arg == "--":
            command = argv[i + 1:]
            break
        else:
            command = argv[i:]
            break
        i += 1

    if not command:
        print("landlock_apply: no command given", file=sys.stderr)
        return 2

    try:
        version = apply_landlock()
        print(f"landlock_apply: ABI v{version} active", file=sys.stderr)
    except LandlockUnavailable as exc:
        if require:
            print(f"landlock_apply: refusing to run without Landlock: {exc}", file=sys.stderr)
            return 13
        print(f"landlock_apply: warning: {exc} (continuing without Landlock)", file=sys.stderr)

    # Drop privileges *after* Landlock so the restriction cannot be relaxed by a more privileged uid.
    if os.getuid() == 0:
        try:
            os.setgroups([])
            os.setgid(gid)
            os.setuid(uid)
        except OSError as exc:  # pragma: no cover
            print(f"landlock_apply: cannot drop privileges: {exc}", file=sys.stderr)
            return 14

    # Load the payload environment (the helper is exec'd under `env -i`, so the environment is
    # completely empty at this point; /run/self-env is the only source).
    for extra in ("/etc/self-env-defaults", "/run/self-env"):
        _load_env_file(extra)
    envfile = "/run/self-env"
    if os.path.exists(envfile):
        try:
            with open(envfile, "r", encoding="utf-8") as handle:
                for line in handle:
                    line = line.strip()
                    if not line.startswith("export "):
                        continue
                    key, _, raw = line[len("export "):].partition("=")
                    if not key:
                        continue
                    # Values were written with shlex.quote(); undo the single-quote wrapping.
                    value = raw
                    if len(value) >= 2 and value[0] == "'" and value[-1] == "'":
                        value = value[1:-1].replace("'\\''", "'")
                    os.environ.setdefault(key, value)
        except OSError as exc:  # pragma: no cover
            print(f"landlock_apply: cannot read {envfile}: {exc}", file=sys.stderr)

    if cwd:
        try:
            os.chdir(cwd)
        except OSError as exc:
            print(f"landlock_apply: cannot enter {cwd}: {exc}", file=sys.stderr)
            return 15

    # Rebuild argv[0] so the payload sees a clean command line.
    os.execvp(command[0], command)
    return 127  # pragma: no cover


if __name__ == "__main__":
    sys.exit(main(sys.argv))
