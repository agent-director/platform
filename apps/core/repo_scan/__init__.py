"""Infer the lowest risk tier that a repository may have from its files.

::

    result = scan(BareRepoTree(git_dir, commit))   # a mirror
    result = scan(DirectoryTree(path))             # a local checkout

A repository is hostile input. Nothing in it is run or imported, no link and no
submodule among its files is followed, and git runs without the programs that a
repository's configuration can name. A git that reads the repository can write to no
file; it can only renew the date of the shared file of a split index, also through a
link in ``.git``. Sizes and time are limited. Whatever a limit or an unreadable file
leaves out makes the scan incomplete, and an incomplete scan has the floor ``T3``.

``.git`` itself may lead to another folder, as it does in a linked worktree. The
result then rests on the files that the other folder lists.

The limits do not cover the memory that git uses to unpack an object. A pod that
scans needs a memory limit of its own.
"""

from repo_scan.rules import RULES_VERSION, Facts, ScanResult, Tier, floor_tier, scan
from repo_scan.tree import (
    BareRepoTree,
    DirectoryTree,
    Entry,
    EntryKind,
    FileTree,
    ScanGap,
    TreeError,
    TreeGap,
)

__all__ = [
    "RULES_VERSION",
    "BareRepoTree",
    "DirectoryTree",
    "Entry",
    "EntryKind",
    "Facts",
    "FileTree",
    "ScanGap",
    "ScanResult",
    "Tier",
    "TreeError",
    "TreeGap",
    "floor_tier",
    "scan",
]
