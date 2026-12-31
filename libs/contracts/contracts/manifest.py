"""The route manifest: every route of the browser-facing API.

The OpenAPI document and the JSON Schemas are assembled from `ROUTES`. A route
that is not listed here, or in `LEGACY_UNMANIFESTED`, is not part of the
contract.
"""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Literal

from pydantic import BaseModel

from contracts.admin_jobs import (
    MAX_BUNDLE_BYTES,
    AdminJob,
    AdminJobList,
    AdminJobPath,
    AdminJobQuery,
    ExportRequestCreate,
    ImportBundleUpload,
    ImportBundleUploaded,
    ImportRequestCreate,
)
from contracts.catalog import (
    CredentialSummaryList,
    LogicalModelCreate,
    LogicalModelList,
    LogicalModelResource,
    LogicalModelUpdate,
    ProjectModelBinding,
    ProjectModelPath,
    ReconcileRunResponse,
    ReconcileStatus,
)
from contracts.conventions import ApiHealthResponse, ErrorResponse, PageQuery
from contracts.identity import (
    MemberQuery,
    MeResponse,
    Permission,
    ProjectCreate,
    ProjectInvitationCreate,
    ProjectInvitationList,
    ProjectInvitationWithdraw,
    ProjectList,
    ProjectMember,
    ProjectMemberList,
    ProjectMemberPath,
    ProjectMembership,
    ProjectMemberUpsert,
    ProjectPath,
    ProjectSummary,
    ProjectUpdate,
    SurfaceIdentity,
    SurfaceIdentityLink,
    SurfaceIdentityList,
    UserAdminView,
    UserCreate,
    UserIdentityPath,
    UserList,
    UserPath,
    UserQuery,
    UserUpdate,
)
from contracts.usage import (
    BudgetStatus,
    BudgetStatusList,
    ModelSlugPath,
    ProjectUsageQuery,
    QuotaHeadroomList,
    UsageQuery,
    UsageResponse,
)

SLUG_CONSTRAINT = "a slug must not have the form of a platform id"
"""Stated by every route that takes a slug, because a JSON Schema cannot."""

NON_MEMBER_CONSTRAINT = (
    "a caller who is not a member and holds none of the platform permissions of "
    "this route gets 404, as for an unknown project"
)
"""Stated by every route below `/api/projects/{project_id}`."""

_ACTIVE_PROJECT_CONSTRAINT = "the members of an archived project cannot be changed"

_LAST_PROJECT_ADMIN_CONSTRAINT = (
    "the last admin of a project cannot be removed or given another role"
)

_HIDDEN_LOGIN_CONSTRAINT = (
    "neither the response time nor rate limiting (429) depends on whether the login "
    "belongs to a user"
)

_INVITATION_CLOSES_CONSTRAINT = (
    "an invitation closes for good when the person becomes a member or is "
    "deactivated, or when the inviter is deactivated or has no stored role left that "
    "allows inviting to the project"
)

_VERIFIED_CONSTRAINT = (
    "an unverified identity cannot accept or decline an invitation (403)"
)

_WORKLOAD_COST_CONSTRAINT = (
    "the costs of a project leave out requests of workloads, such as agent runs"
)

_ONE_ACTIVE_JOB_CONSTRAINT = "a user has at most one pending or running job"

_BREAK_GLASS_USER_CONSTRAINT = (
    "the break-glass user cannot be changed, linked or added to a project"
)

_CATALOG_OWNER_CONSTRAINT = (
    "the catalog and the credential list hold what belongs to the owner of the "
    "installation; a record of another owner counts as missing"
)

_MODEL_CONTENT_CONSTRAINTS = (
    (
        "each deployment credential must name an existing global credential; one that "
        "belongs to an outside account, as every one made for an integration does, "
        "counts as missing, and the answer does not say so (422)"
    ),
    (
        "the host of each deployment must be one that the configuration of the "
        "platform allows for its provider and its credential (422)"
    ),
    (
        "a deployment without api_base uses the default host of its provider, and "
        "needs api_base when the provider has none (422)"
    ),
    (
        "extra_body with lora needs cache_prompt false in extra_body and "
        "cache_enabled false (422)"
    ),
    "extra_body nests at most 48 levels (422)",
    "a deployment of the provider gemini or bedrock cannot have query_params (422)",
)


class Binary:
    """Marks a response whose body is raw bytes (`application/octet-stream`).

    Use the class itself as the response type; it is never instantiated.
    """


@dataclass(frozen=True, kw_only=True)
class Route:
    """One operation of the API.

    `permissions` lists the `Permission` values of which the caller needs any
    one; it is empty exactly when `auth` is `public`. `constraints` states
    conditions the handler enforces beyond the permissions. `path_params`,
    `query` and `request` are models whose fields become the path parameters,
    the query parameters and the request body. A response of `None` means no
    body and is allowed only for 204. `roadmap_entry` names the roadmap entry
    that builds the backend, or `0.x` for a route that already exists.
    """

    method: Literal["GET", "POST", "PUT", "PATCH", "DELETE"]
    path: str
    operation_id: str
    domain: Literal["health", "identity", "projects", "catalog", "admin_jobs", "usage"]
    summary: str
    auth: Literal["public", "human"]
    permissions: tuple[str, ...] = ()
    constraints: tuple[str, ...] = ()
    path_params: type[BaseModel] | None = None
    query: type[BaseModel] | None = None
    request: type[BaseModel] | None = None
    request_media_type: Literal["application/json", "multipart/form-data"] = (
        "application/json"
    )
    responses: Mapping[int, type[BaseModel] | type[Binary] | None]
    status: Literal["planned", "implemented"]
    roadmap_entry: str


def _errors(*statuses: int) -> dict[int, type[ErrorResponse]]:
    """Return the error responses of a `human` route: 401, 403, 429 and `statuses`."""
    return dict.fromkeys(sorted({401, 403, 429, *statuses}), ErrorResponse)


ROUTES: tuple[Route, ...] = (
    Route(
        method="GET",
        path="/health",
        operation_id="getHealth",
        domain="health",
        summary="Check that the API is running",
        auth="public",
        responses={200: ApiHealthResponse},
        status="implemented",
        roadmap_entry="0.x",
    ),
    Route(
        method="GET",
        path="/api/me",
        operation_id="getMe",
        domain="identity",
        summary="Get the caller, their memberships and their permissions",
        auth="human",
        permissions=(Permission.session_view,),
        responses={200: MeResponse, **_errors()},
        status="planned",
        roadmap_entry="1.2",
    ),
    Route(
        method="GET",
        path="/api/users",
        operation_id="listUsers",
        domain="identity",
        summary="List users",
        auth="human",
        permissions=(Permission.platform_users_view,),
        query=UserQuery,
        responses={200: UserList, **_errors(422)},
        status="planned",
        roadmap_entry="1.2",
    ),
    Route(
        method="POST",
        path="/api/users",
        operation_id="createUser",
        domain="identity",
        summary="Create a user with a verified Tailscale identity",
        auth="human",
        permissions=(Permission.platform_users_manage,),
        constraints=(
            "login must not have the form of a platform id",
            "tailnet must be the tailnet this server is configured for",
            "the login must not be in use (409)",
            "the login of the break-glass user counts as taken (409)",
        ),
        request=UserCreate,
        responses={201: UserAdminView, **_errors(400, 409, 422)},
        status="planned",
        roadmap_entry="1.2",
    ),
    Route(
        method="PATCH",
        path="/api/users/{user_id}",
        operation_id="updateUser",
        domain="identity",
        summary="Change a user",
        auth="human",
        permissions=(Permission.platform_users_manage,),
        constraints=(
            "the last active admin cannot be demoted or deactivated",
            "a caller cannot change their own platform_role or is_active",
            _BREAK_GLASS_USER_CONSTRAINT,
        ),
        path_params=UserPath,
        request=UserUpdate,
        responses={200: UserAdminView, **_errors(400, 404, 409, 422)},
        status="planned",
        roadmap_entry="1.2",
    ),
    Route(
        method="GET",
        path="/api/users/{user_id}/identities",
        operation_id="listUserIdentities",
        domain="identity",
        summary="List the identities of a user",
        auth="human",
        permissions=(Permission.platform_users_view,),
        path_params=UserPath,
        responses={200: SurfaceIdentityList, **_errors(404, 422)},
        status="planned",
        roadmap_entry="1.2",
    ),
    Route(
        method="POST",
        path="/api/users/{user_id}/identities",
        operation_id="linkUserIdentity",
        domain="identity",
        summary="Link an unverified identity to a user",
        auth="human",
        permissions=(Permission.platform_users_manage,),
        constraints=(
            "a user has at most 50 identities",
            "the account must not be linked to any user yet (409)",
            _BREAK_GLASS_USER_CONSTRAINT,
        ),
        path_params=UserPath,
        request=SurfaceIdentityLink,
        responses={201: SurfaceIdentity, **_errors(400, 404, 409, 422)},
        status="planned",
        roadmap_entry="1.2",
    ),
    Route(
        method="POST",
        path="/api/users/{user_id}/identities/{identity_id}/verify",
        operation_id="verifyUserIdentity",
        domain="identity",
        summary="Attest that an identity belongs to the user",
        auth="human",
        permissions=(Permission.platform_users_manage,),
        constraints=(_BREAK_GLASS_USER_CONSTRAINT,),
        path_params=UserIdentityPath,
        responses={200: SurfaceIdentity, **_errors(404, 409, 422)},
        status="planned",
        roadmap_entry="1.2",
    ),
    Route(
        method="DELETE",
        path="/api/users/{user_id}/identities/{identity_id}",
        operation_id="deleteUserIdentity",
        domain="identity",
        summary="Remove an identity from a user",
        auth="human",
        permissions=(Permission.platform_users_manage,),
        constraints=(
            "a tailscale identity cannot be deleted",
            _BREAK_GLASS_USER_CONSTRAINT,
        ),
        path_params=UserIdentityPath,
        responses={204: None, **_errors(404, 409, 422)},
        status="planned",
        roadmap_entry="1.2",
    ),
    Route(
        method="GET",
        path="/api/projects",
        operation_id="listProjects",
        domain="projects",
        summary="List the caller's projects",
        auth="human",
        permissions=(Permission.session_view,),
        constraints=(
            (
                "with platform.projects.list_all, every project is returned, with "
                "my_role and goals null where the caller is not a member"
            ),
        ),
        query=PageQuery,
        responses={200: ProjectList, **_errors(422)},
        status="planned",
        roadmap_entry="1.2",
    ),
    Route(
        method="GET",
        path="/api/projects/{project_id}",
        operation_id="getProject",
        domain="projects",
        summary="Get a project",
        auth="human",
        permissions=(
            Permission.project_view,
            Permission.platform_projects_list_all,
        ),
        constraints=(
            (
                "with platform.projects.list_all, a caller who is not a member gets the "
                "project with my_role and goals null"
            ),
            NON_MEMBER_CONSTRAINT,
        ),
        path_params=ProjectPath,
        responses={200: ProjectSummary, **_errors(404, 422)},
        status="planned",
        roadmap_entry="1.2",
    ),
    Route(
        method="POST",
        path="/api/projects",
        operation_id="createProject",
        domain="projects",
        summary="Create a project",
        auth="human",
        permissions=(Permission.platform_projects_create,),
        constraints=(
            SLUG_CONSTRAINT,
            "the slug must not be in use by another project of the same owner (409)",
            (
                "a new project has no members, so my_role and goals are null; a caller "
                "with platform.memberships.manage adds the first member"
            ),
        ),
        request=ProjectCreate,
        responses={201: ProjectSummary, **_errors(400, 409, 422)},
        status="planned",
        roadmap_entry="1.1b",
    ),
    Route(
        method="PATCH",
        path="/api/projects/{project_id}",
        operation_id="updateProject",
        domain="projects",
        summary="Change a project",
        auth="human",
        permissions=(Permission.project_manage,),
        constraints=(
            "an archived project cannot be changed (409)",
            NON_MEMBER_CONSTRAINT,
        ),
        path_params=ProjectPath,
        request=ProjectUpdate,
        responses={200: ProjectSummary, **_errors(400, 404, 409, 422)},
        status="planned",
        roadmap_entry="1.1b",
    ),
    Route(
        method="POST",
        path="/api/projects/{project_id}/archive",
        operation_id="archiveProject",
        domain="projects",
        summary="Archive a project",
        auth="human",
        permissions=(Permission.project_manage,),
        constraints=(
            "archiving an archived project returns it unchanged (200)",
            NON_MEMBER_CONSTRAINT,
        ),
        path_params=ProjectPath,
        responses={200: ProjectSummary, **_errors(404, 422)},
        status="planned",
        roadmap_entry="1.1b",
    ),
    Route(
        method="GET",
        path="/api/projects/{project_id}/members",
        operation_id="listMembers",
        domain="projects",
        summary="List the members of a project",
        auth="human",
        permissions=(
            Permission.project_view,
            Permission.platform_memberships_manage,
        ),
        constraints=(NON_MEMBER_CONSTRAINT,),
        path_params=ProjectPath,
        query=MemberQuery,
        responses={200: ProjectMemberList, **_errors(404, 422)},
        status="planned",
        roadmap_entry="1.2",
    ),
    Route(
        method="PUT",
        path="/api/projects/{project_id}/members/{user_id}",
        operation_id="putMember",
        domain="projects",
        summary="Add a member to a project or change their role",
        auth="human",
        permissions=(
            Permission.project_members_manage,
            Permission.platform_memberships_manage,
        ),
        constraints=(
            _LAST_PROJECT_ADMIN_CONSTRAINT,
            "an inactive user cannot be added or given another role",
            (
                "a caller who does not know the user_id uses an invitation; looking "
                "one up needs platform.users.view"
            ),
            _ACTIVE_PROJECT_CONSTRAINT,
            NON_MEMBER_CONSTRAINT,
            _BREAK_GLASS_USER_CONSTRAINT,
        ),
        path_params=ProjectMemberPath,
        request=ProjectMemberUpsert,
        responses={200: ProjectMember, **_errors(400, 404, 409, 422)},
        status="planned",
        roadmap_entry="1.2",
    ),
    Route(
        method="DELETE",
        path="/api/projects/{project_id}/members/{user_id}",
        operation_id="deleteMember",
        domain="projects",
        summary="Remove a member from a project",
        auth="human",
        permissions=(
            Permission.project_members_manage,
            Permission.platform_memberships_manage,
        ),
        constraints=(
            _LAST_PROJECT_ADMIN_CONSTRAINT,
            _ACTIVE_PROJECT_CONSTRAINT,
            NON_MEMBER_CONSTRAINT,
        ),
        path_params=ProjectMemberPath,
        responses={204: None, **_errors(404, 409, 422)},
        status="planned",
        roadmap_entry="1.2",
    ),
    Route(
        method="POST",
        path="/api/projects/{project_id}/invitations",
        operation_id="inviteMember",
        domain="projects",
        summary="Invite a person to a project by login",
        auth="human",
        permissions=(
            Permission.project_members_manage,
            Permission.platform_memberships_manage,
        ),
        constraints=(
            (
                "the response is the same (204) whether or not the login belongs to a "
                "user, and also for an inactive user, the break-glass user, an "
                "existing member and a login with the form of a platform id"
            ),
            _HIDDEN_LOGIN_CONSTRAINT,
            (
                "an invitation of anyone but an active user who is not yet "
                "a member and is not the break-glass user is discarded and has no effect later"
            ),
            _INVITATION_CLOSES_CONSTRAINT,
            (
                "a new invitation of the same user to the same project replaces the "
                "earlier one"
            ),
            "nobody can be invited to an archived project (409)",
            NON_MEMBER_CONSTRAINT,
        ),
        path_params=ProjectPath,
        request=ProjectInvitationCreate,
        responses={204: None, **_errors(400, 404, 409, 422)},
        status="planned",
        roadmap_entry="1.2",
    ),
    Route(
        method="POST",
        path="/api/projects/{project_id}/invitations/withdraw",
        operation_id="withdrawInvitation",
        domain="projects",
        summary="Withdraw the open invitation of a person to a project",
        auth="human",
        permissions=(
            Permission.project_members_manage,
            Permission.platform_memberships_manage,
        ),
        constraints=(
            (
                "the response is the same (204) whether or not the login belongs to a "
                "user or has an open invitation"
            ),
            _HIDDEN_LOGIN_CONSTRAINT,
            (
                "an open invitation is withdrawn whoever sent it; a membership that "
                "was already accepted stays"
            ),
            "the invited person is not told",
            "an invitation to an archived project can be withdrawn too",
            NON_MEMBER_CONSTRAINT,
        ),
        path_params=ProjectPath,
        request=ProjectInvitationWithdraw,
        responses={204: None, **_errors(400, 404, 422)},
        status="planned",
        roadmap_entry="1.2",
    ),
    Route(
        method="GET",
        path="/api/me/invitations",
        operation_id="listMyInvitations",
        domain="projects",
        summary="List the caller's open invitations",
        auth="human",
        permissions=(Permission.session_view,),
        query=PageQuery,
        responses={200: ProjectInvitationList, **_errors(422)},
        status="planned",
        roadmap_entry="1.2",
    ),
    Route(
        method="POST",
        path="/api/me/invitations/{project_id}/accept",
        operation_id="acceptInvitation",
        domain="projects",
        summary="Accept an invitation and become a member of the project",
        auth="human",
        permissions=(Permission.session_view,),
        constraints=(
            _VERIFIED_CONSTRAINT,
            "a project without an open invitation of the caller is a 404",
            _INVITATION_CLOSES_CONSTRAINT,
            "an invitation to an archived project cannot be accepted (409)",
        ),
        path_params=ProjectPath,
        responses={200: ProjectMembership, **_errors(404, 409, 422)},
        status="planned",
        roadmap_entry="1.2",
    ),
    Route(
        method="POST",
        path="/api/me/invitations/{project_id}/decline",
        operation_id="declineInvitation",
        domain="projects",
        summary="Decline an invitation without telling the person who sent it",
        auth="human",
        permissions=(Permission.session_view,),
        constraints=(
            _VERIFIED_CONSTRAINT,
            "a project without an open invitation of the caller is a 404",
        ),
        path_params=ProjectPath,
        responses={204: None, **_errors(404, 422)},
        status="planned",
        roadmap_entry="1.2",
    ),
    Route(
        method="POST",
        path="/api/admin/exports",
        operation_id="createExport",
        domain="admin_jobs",
        summary="Start an export of the definitions to an encrypted bundle",
        auth="human",
        permissions=(Permission.platform_admin_jobs_manage,),
        constraints=(
            SLUG_CONSTRAINT,
            (
                "project_slug, together with project_owner when it is given, must name "
                "an existing project (422)"
            ),
            (
                "a project_slug that projects of several owners share needs "
                "project_owner; without it the request is refused, and the detail "
                "names owners to choose from, as many as fit (409)"
            ),
            _ONE_ACTIVE_JOB_CONSTRAINT,
        ),
        request=ExportRequestCreate,
        responses={202: AdminJob, **_errors(400, 409, 422, 503)},
        status="planned",
        roadmap_entry="1.2",
    ),
    Route(
        method="POST",
        path="/api/admin/import-bundles",
        operation_id="uploadImportBundle",
        domain="admin_jobs",
        summary="Upload a signed bundle to import",
        auth="human",
        permissions=(Permission.platform_admin_jobs_manage,),
        constraints=(
            "a user has at most 2 unexpired uploads",
            f"the bundle is at most {MAX_BUNDLE_BYTES} bytes",
        ),
        request=ImportBundleUpload,
        request_media_type="multipart/form-data",
        responses={201: ImportBundleUploaded, **_errors(400, 409, 413, 415, 422)},
        status="planned",
        roadmap_entry="1.2",
    ),
    Route(
        method="POST",
        path="/api/admin/imports",
        operation_id="createImport",
        domain="admin_jobs",
        summary="Start an import, or a dry run of one",
        auth="human",
        permissions=(Permission.platform_admin_jobs_manage,),
        constraints=(
            "allow_role_grants=true additionally requires platform.users.manage",
            (
                "applying a credential or account grant additionally requires "
                "platform.catalog.manage"
            ),
            _ONE_ACTIVE_JOB_CONSTRAINT,
            "a bundle that is unknown, or that the caller may not use, is a 404",
            "expected_sha256 must equal the sha256 of the bundle (409)",
            (
                "expected_role_grants_sha256 must equal the role_grants_sha256 of a "
                "succeeded dry run of the same bundle (409)"
            ),
            "an expired bundle is a 410",
        ),
        request=ImportRequestCreate,
        responses={202: AdminJob, **_errors(400, 404, 409, 410, 422, 503)},
        status="planned",
        roadmap_entry="1.2",
    ),
    Route(
        method="GET",
        path="/api/admin/jobs",
        operation_id="listAdminJobs",
        domain="admin_jobs",
        summary="List export and import jobs",
        auth="human",
        permissions=(Permission.platform_admin_jobs_manage,),
        query=AdminJobQuery,
        responses={200: AdminJobList, **_errors(422)},
        status="planned",
        roadmap_entry="1.2",
    ),
    Route(
        method="GET",
        path="/api/admin/jobs/{job_id}",
        operation_id="getAdminJob",
        domain="admin_jobs",
        summary="Get an export or import job",
        auth="human",
        permissions=(Permission.platform_admin_jobs_manage,),
        path_params=AdminJobPath,
        responses={200: AdminJob, **_errors(404, 422)},
        status="planned",
        roadmap_entry="1.2",
    ),
    Route(
        method="POST",
        path="/api/admin/jobs/{job_id}/cancel",
        operation_id="cancelAdminJob",
        domain="admin_jobs",
        summary="Cancel a job that has not started",
        auth="human",
        permissions=(Permission.platform_admin_jobs_manage,),
        constraints=("only a pending job can be cancelled",),
        path_params=AdminJobPath,
        responses={200: AdminJob, **_errors(404, 409, 422)},
        status="planned",
        roadmap_entry="1.2",
    ),
    Route(
        method="GET",
        path="/api/admin/jobs/{job_id}/download",
        operation_id="downloadExport",
        domain="admin_jobs",
        summary=(
            "Download the encrypted file of an export, with the headers "
            '`Content-Disposition: attachment; filename="export-<id>.tar.age"`, '
            "`Cache-Control: no-store` and `X-Content-Type-Options: nosniff`"
        ),
        auth="human",
        permissions=(Permission.platform_admin_jobs_manage,),
        constraints=(
            "a job that is not an export is a 404",
            "an export that is pending, running, failed or cancelled is a 409",
            "an expired export is a 410",
        ),
        path_params=AdminJobPath,
        responses={200: Binary, **_errors(404, 409, 410, 422)},
        status="planned",
        roadmap_entry="1.2",
    ),
    Route(
        method="GET",
        path="/api/catalog/models",
        operation_id="listModels",
        domain="catalog",
        summary="List the logical models",
        auth="human",
        permissions=(Permission.platform_catalog_view,),
        constraints=(_CATALOG_OWNER_CONSTRAINT,),
        query=PageQuery,
        responses={200: LogicalModelList, **_errors(422)},
        status="planned",
        roadmap_entry="1.3",
    ),
    Route(
        method="POST",
        path="/api/catalog/models",
        operation_id="createModel",
        domain="catalog",
        summary="Create a logical model",
        auth="human",
        permissions=(Permission.platform_catalog_manage,),
        constraints=(
            SLUG_CONSTRAINT,
            _CATALOG_OWNER_CONSTRAINT,
            "the slug must not be in use by another logical model (409)",
            *_MODEL_CONTENT_CONSTRAINTS,
        ),
        request=LogicalModelCreate,
        responses={201: LogicalModelResource, **_errors(400, 409, 422)},
        status="planned",
        roadmap_entry="1.3",
    ),
    Route(
        method="GET",
        path="/api/catalog/models/{slug}",
        operation_id="getModel",
        domain="catalog",
        summary="Get a logical model",
        auth="human",
        permissions=(Permission.platform_catalog_view,),
        constraints=(SLUG_CONSTRAINT, _CATALOG_OWNER_CONSTRAINT),
        path_params=ModelSlugPath,
        responses={200: LogicalModelResource, **_errors(404, 422)},
        status="planned",
        roadmap_entry="1.3",
    ),
    Route(
        method="PUT",
        path="/api/catalog/models/{slug}",
        operation_id="updateModel",
        domain="catalog",
        summary="Replace the definition and the credentials of a logical model",
        auth="human",
        permissions=(Permission.platform_catalog_manage,),
        constraints=(
            SLUG_CONSTRAINT,
            _CATALOG_OWNER_CONSTRAINT,
            "a slug never changes: definition.slug must equal the one in the path (422)",
            "expected_version must be the current version of the model (409)",
            (
                "the name of a model that overrides another model, or that another "
                "model overrides, cannot be changed (409)"
            ),
            *_MODEL_CONTENT_CONSTRAINTS,
        ),
        path_params=ModelSlugPath,
        request=LogicalModelUpdate,
        responses={200: LogicalModelResource, **_errors(400, 404, 409, 422)},
        status="planned",
        roadmap_entry="1.3",
    ),
    Route(
        method="DELETE",
        path="/api/catalog/models/{slug}",
        operation_id="deleteModel",
        domain="catalog",
        summary="Delete a logical model",
        auth="human",
        permissions=(Permission.platform_catalog_manage,),
        constraints=(
            SLUG_CONSTRAINT,
            _CATALOG_OWNER_CONSTRAINT,
            (
                "a model cannot be deleted while an agent or a block uses it, another "
                "model overrides it or a project is bound to it (409)"
            ),
        ),
        path_params=ModelSlugPath,
        responses={204: None, **_errors(404, 409, 422)},
        status="planned",
        roadmap_entry="1.3",
    ),
    Route(
        method="GET",
        path="/api/catalog/models/{slug}/status",
        operation_id="getModelStatus",
        domain="catalog",
        summary="Get how far the gateway has taken over a logical model",
        auth="human",
        permissions=(Permission.platform_catalog_view,),
        constraints=(SLUG_CONSTRAINT, _CATALOG_OWNER_CONSTRAINT),
        path_params=ModelSlugPath,
        responses={200: ReconcileStatus, **_errors(404, 422)},
        status="planned",
        roadmap_entry="1.3",
    ),
    Route(
        method="POST",
        path="/api/catalog/reconcile",
        operation_id="reconcileModels",
        domain="catalog",
        summary="Compare the gateway with the catalog now and repair differences",
        auth="human",
        permissions=(Permission.platform_catalog_manage,),
        responses={202: ReconcileRunResponse, **_errors()},
        status="planned",
        roadmap_entry="1.3",
    ),
    Route(
        method="GET",
        path="/api/credentials",
        operation_id="listCredentials",
        domain="catalog",
        summary="List the global credentials that a model can use, without their secrets",
        auth="human",
        permissions=(Permission.platform_catalog_view,),
        constraints=(
            _CATALOG_OWNER_CONSTRAINT,
            (
                "a credential that belongs to an outside account, as every one made "
                "for an integration does, is left out"
            ),
        ),
        query=PageQuery,
        responses={200: CredentialSummaryList, **_errors(422)},
        status="planned",
        roadmap_entry="1.3",
    ),
    Route(
        method="GET",
        path="/api/projects/{project_id}/models",
        operation_id="listProjectModels",
        domain="catalog",
        summary="List the logical models that a project is bound to",
        auth="human",
        permissions=(Permission.project_view, Permission.platform_catalog_manage),
        constraints=(
            (
                "the models belong to the owner of the project, which an import can "
                "make another than the owner of the installation"
            ),
            NON_MEMBER_CONSTRAINT,
        ),
        path_params=ProjectPath,
        query=PageQuery,
        responses={200: LogicalModelList, **_errors(404, 422)},
        status="planned",
        roadmap_entry="1.3",
    ),
    Route(
        method="PUT",
        path="/api/projects/{project_id}/models/{slug}",
        operation_id="bindProjectModel",
        domain="catalog",
        summary="Allow a project to use a logical model",
        auth="human",
        permissions=(Permission.platform_catalog_manage,),
        constraints=(
            SLUG_CONSTRAINT,
            "a binding that exists already is returned unchanged (200)",
            "a model cannot be bound to an archived project (409)",
            (
                "the project must belong to the owner of the installation, as every "
                "model of the catalog does (409)"
            ),
            (
                "a project cannot be bound to two models that override the same global "
                "model (409)"
            ),
            NON_MEMBER_CONSTRAINT,
        ),
        path_params=ProjectModelPath,
        responses={200: ProjectModelBinding, **_errors(404, 409, 422)},
        status="planned",
        roadmap_entry="1.3",
    ),
    Route(
        method="DELETE",
        path="/api/projects/{project_id}/models/{slug}",
        operation_id="unbindProjectModel",
        domain="catalog",
        summary="Stop a project from using a logical model",
        auth="human",
        permissions=(Permission.platform_catalog_manage,),
        constraints=(
            SLUG_CONSTRAINT,
            "a model that the project is not bound to is a 404",
            (
                "a model can be unbound from an archived project too, because a "
                "binding keeps the model from being deleted"
            ),
            NON_MEMBER_CONSTRAINT,
        ),
        path_params=ProjectModelPath,
        responses={204: None, **_errors(404, 422)},
        status="planned",
        roadmap_entry="1.3",
    ),
    Route(
        method="GET",
        path="/api/usage/costs",
        operation_id="getUsageCosts",
        domain="usage",
        summary="Get what model calls cost",
        auth="human",
        permissions=(Permission.platform_usage_view,),
        constraints=(SLUG_CONSTRAINT, _WORKLOAD_COST_CONSTRAINT),
        query=UsageQuery,
        responses={200: UsageResponse, **_errors(422)},
        status="planned",
        roadmap_entry="1.5",
    ),
    Route(
        method="GET",
        path="/api/projects/{project_id}/usage/costs",
        operation_id="getProjectUsageCosts",
        domain="usage",
        summary="Get what the model calls of a project cost",
        auth="human",
        permissions=(Permission.project_usage_view,),
        constraints=(
            SLUG_CONSTRAINT,
            _WORKLOAD_COST_CONSTRAINT,
            NON_MEMBER_CONSTRAINT,
        ),
        path_params=ProjectPath,
        query=ProjectUsageQuery,
        responses={200: UsageResponse, **_errors(404, 422)},
        status="planned",
        roadmap_entry="1.5",
    ),
    Route(
        method="GET",
        path="/api/budgets",
        operation_id="listBudgets",
        domain="usage",
        summary="List the budgets of the logical models",
        auth="human",
        permissions=(Permission.platform_usage_view,),
        query=PageQuery,
        responses={200: BudgetStatusList, **_errors(422)},
        status="planned",
        roadmap_entry="1.4",
    ),
    Route(
        method="GET",
        path="/api/catalog/models/{slug}/budget",
        operation_id="getModelBudget",
        domain="usage",
        summary="Get the budget of a logical model",
        auth="human",
        permissions=(Permission.platform_usage_view,),
        constraints=(SLUG_CONSTRAINT,),
        path_params=ModelSlugPath,
        responses={200: BudgetStatus, **_errors(404, 422)},
        status="planned",
        roadmap_entry="1.4",
    ),
    Route(
        method="GET",
        path="/api/catalog/models/{slug}/quota",
        operation_id="getModelQuota",
        domain="usage",
        summary="Get the provider quotas left for a logical model",
        auth="human",
        permissions=(Permission.platform_usage_view,),
        constraints=(SLUG_CONSTRAINT,),
        path_params=ModelSlugPath,
        responses={200: QuotaHeadroomList, **_errors(404, 422)},
        status="planned",
        roadmap_entry="1.4",
    ),
)

# Routes that exist but are deliberately not described by the manifest, as exact
# (method, path) pairs.
LEGACY_UNMANIFESTED: frozenset[tuple[str, str]] = frozenset(
    {
        ("GET", "/api/config"),
        ("POST", "/api/config"),
        # Streams its response, which an OpenAPI response model cannot describe.
        ("POST", "/v1/chat/completions"),
        # The orchestrator's workflow routes have no contract.
        ("POST", "/api/workflows"),
        ("GET", "/api/workflows/{workflow_id}/state"),
        ("POST", "/api/workflows/{workflow_id}/signal"),
    }
)


def routes_by_domain(
    routes: Sequence[Route] = ROUTES,
) -> dict[str, tuple[Route, ...]]:
    """Group routes by domain, keeping their order."""
    grouped: dict[str, list[Route]] = {}
    for route in routes:
        grouped.setdefault(route.domain, []).append(route)
    return {domain: tuple(items) for domain, items in grouped.items()}


def is_unsafe(route: Route) -> bool:
    """Return True when the route changes state, so it needs the CSRF header."""
    return route.method != "GET"


def fastapi_responses(
    operation_id: str,
    routes: Sequence[Route] = ROUTES,
) -> dict[int | str, dict[str, Any]]:
    """Build FastAPI's ``responses=`` map for every documented non-2xx status."""
    for route in routes:
        if route.operation_id == operation_id:
            return {
                status: {"model": model}
                for status, model in route.responses.items()
                if not (200 <= status < 300)
                and model is not None
                and model is not Binary
            }
    raise KeyError(f"Unknown operation_id: {operation_id!r}")
