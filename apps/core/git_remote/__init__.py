"""Git connections that cannot be led into a private network.

Every git command that reaches the outside goes through this package::

    remote = parse_remote(address)          # contracts.remotes, no network
    pinned = resolve_public(remote)         # resolves the name, checks every address
    result = run_git(pinned, None, ["ls-remote"], timeout_s=30)

Resolve before **every** connection and never store a ``PinnedRemote``. DNS may
answer differently a minute later, so an address that was checked when a
repository was saved proves nothing now. ``run_git`` refuses a ``PinnedRemote``
older than 60 seconds, and one cannot be copied or pickled.

git is tied to the checked addresses: it never resolves the name itself, follows
no redirect, connects to no other address that a server names, and reads no
configuration but the few keys that ``create_bare`` writes.

A proxy would undo this. git hands a proxy the *name*, and the proxy resolves it
again. These commands therefore ignore every proxy setting. If git ever has to
leave through a proxy, that proxy must refuse private addresses itself.

A network policy that blocks ``BLOCKED_IPV4_CIDRS`` is the second wall, and a pod
that fetches needs it. This package does not replace it.
"""

from git_remote.command import (
    GitError,
    GitErrorReason,
    GitResult,
    HttpsToken,
    SshFiles,
    create_bare,
    git_command,
    run_git,
)
from git_remote.resolve import (
    BLOCKED_IPV4_CIDRS,
    EXTRA_BLOCKED,
    EXTRA_BLOCKED_ENV,
    ExtraBlockedError,
    HostRefused,
    PinnedRemote,
    RefusalReason,
    extra_blocked_from_env,
    is_public,
    resolve_public,
)

__all__ = [
    "BLOCKED_IPV4_CIDRS",
    "EXTRA_BLOCKED",
    "EXTRA_BLOCKED_ENV",
    "ExtraBlockedError",
    "GitError",
    "GitErrorReason",
    "GitResult",
    "HostRefused",
    "HttpsToken",
    "PinnedRemote",
    "RefusalReason",
    "SshFiles",
    "create_bare",
    "extra_blocked_from_env",
    "git_command",
    "is_public",
    "resolve_public",
    "run_git",
]
