import { http } from "msw";
import { contractRoute } from "../route.ts";

export const memberHandlers = [
	http.get("/api/projects/:project_id/members", contractRoute("listMembers")),
	http.put(
		"/api/projects/:project_id/members/:user_id",
		contractRoute("putMember"),
	),
	http.delete(
		"/api/projects/:project_id/members/:user_id",
		contractRoute("deleteMember"),
	),
];
