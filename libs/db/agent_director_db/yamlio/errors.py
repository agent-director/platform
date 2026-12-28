"""Typed refusals of the definitions import and export.

This module imports only the standard library, so a caller that maps the codes
to exit codes needs no operational dependency.
"""

from enum import StrEnum
from typing import Final

OUTPUT_EXISTS_MESSAGE: Final = "the output file already exists"
"""Why an export or a pack refused a ``.tar.gz`` path that is already taken."""


class ImportRejectCode(StrEnum):
    """Why an import was refused; every refusal carries exactly one."""

    SIGNATURE_ABSENT = "signature_absent"
    SIGNATURE_INVALID = "signature_invalid"
    REVISION_MISMATCH = "revision_mismatch"
    HASH_MISMATCH = "hash_mismatch"
    ROLE_GRANTS_REFUSED = "role_grants_refused"
    CONFLICT = "conflict"
    INVALID = "invalid"


class ImportRejected(Exception):
    """The bundle or the target was refused.

    The message names the rule and the place. A conflict message may name the
    natural-key parts of a row (logins, slugs, ``owner/project#position``) and the id
    of a credential or an outside account, which are validated for shape and are not
    secret; every other message names no submitted value.
    """

    def __init__(
        self, message: str, code: ImportRejectCode = ImportRejectCode.INVALID
    ) -> None:
        super().__init__(message)
        self.code = code


class SignatureRejected(ImportRejected):
    """The manifest signature is missing, malformed, or not made by a trusted key."""

    def __init__(
        self,
        message: str,
        code: ImportRejectCode = ImportRejectCode.SIGNATURE_INVALID,
    ) -> None:
        super().__init__(message, code)


class ExportRefused(Exception):
    """An export or a pack was refused before anything was written.

    It is separate from ``ImportRejected``: the operator's own request or
    directory is at fault, not a bundle offered for import.
    """
