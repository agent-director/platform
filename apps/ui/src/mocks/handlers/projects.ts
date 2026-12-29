import { http } from "msw";
import { contractRoute } from "../route.ts";

export const projectHandlers = [
	http.get("/api/projects", contractRoute("listProjects")),
	http.post("/api/projects", contractRoute("createProject")),
	http.get("/api/projects/:project_id", contractRoute("getProject")),
	http.patch("/api/projects/:project_id", contractRoute("updateProject")),
	http.post(
		"/api/projects/:project_id/archive",
		contractRoute("archiveProject"),
	),
];
