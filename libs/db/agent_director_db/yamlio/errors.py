"""Typed refusals of the definitions import and export.

This module imports only the standard library, so a caller that maps the codes
to exit codes needs no operational dependency.
"""

from enum import StrEnum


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

    The message names the rule and the place, never a submitted value.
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
    """An export was refused before anything was written."""
