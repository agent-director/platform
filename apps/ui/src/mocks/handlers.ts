import { adminJobHandlers } from "./handlers/admin-jobs.ts";
import { catalogHandlers } from "./handlers/catalog.ts";
import { healthHandlers } from "./handlers/health.ts";
import { invitationHandlers } from "./handlers/invitations.ts";
import { legacyHandlers } from "./handlers/legacy.ts";
import { meHandlers } from "./handlers/me.ts";
import { memberHandlers } from "./handlers/members.ts";
import { projectHandlers } from "./handlers/projects.ts";
import { surfaceIdentityHandlers } from "./handlers/surface-identities.ts";
import { usageHandlers } from "./handlers/usage.ts";
import { userHandlers } from "./handlers/users.ts";

export const handlers = [
	...adminJobHandlers,
	...catalogHandlers,
	...healthHandlers,
	...invitationHandlers,
	...legacyHandlers,
	...meHandlers,
	...memberHandlers,
	...projectHandlers,
	...surfaceIdentityHandlers,
	...usageHandlers,
	...userHandlers,
];
