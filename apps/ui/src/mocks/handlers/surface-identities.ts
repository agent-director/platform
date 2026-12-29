import { http } from "msw";
import { contractRoute } from "../route.ts";

export const surfaceIdentityHandlers = [
	http.get(
		"/api/users/:user_id/identities",
		contractRoute("listUserIdentities"),
	),
	http.post(
		"/api/users/:user_id/identities",
		contractRoute("linkUserIdentity"),
	),
	http.delete(
		"/api/users/:user_id/identities/:identity_id",
		contractRoute("deleteUserIdentity"),
	),
	http.post(
		"/api/users/:user_id/identities/:identity_id/verify",
		contractRoute("verifyUserIdentity"),
	),
];
