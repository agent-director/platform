import { http } from "msw";
import { contractRoute } from "../route.ts";

export const invitationHandlers = [
	http.get("/api/me/invitations", contractRoute("listMyInvitations")),
	http.post(
		"/api/me/invitations/:project_id/accept",
		contractRoute("acceptInvitation"),
	),
	http.post(
		"/api/me/invitations/:project_id/decline",
		contractRoute("declineInvitation"),
	),
	http.post(
		"/api/projects/:project_id/invitations",
		contractRoute("inviteMember"),
	),
	http.post(
		"/api/projects/:project_id/invitations/withdraw",
		contractRoute("withdrawInvitation"),
	),
];
