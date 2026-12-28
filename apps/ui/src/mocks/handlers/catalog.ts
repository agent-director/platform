import { http } from "msw";
import { contractRoute } from "../route.ts";

export const catalogHandlers = [
	http.get("/api/catalog/models", contractRoute("listModels")),
	http.post("/api/catalog/models", contractRoute("createModel")),
	http.get("/api/catalog/models/:slug", contractRoute("getModel")),
	http.put("/api/catalog/models/:slug", contractRoute("updateModel")),
	http.delete("/api/catalog/models/:slug", contractRoute("deleteModel")),
	http.get("/api/catalog/models/:slug/status", contractRoute("getModelStatus")),
	http.post("/api/catalog/reconcile", contractRoute("reconcileModels")),
	http.get("/api/credentials", contractRoute("listCredentials")),
	http.get(
		"/api/projects/:project_id/models",
		contractRoute("listProjectModels"),
	),
	http.put(
		"/api/projects/:project_id/models/:slug",
		contractRoute("bindProjectModel"),
	),
	http.delete(
		"/api/projects/:project_id/models/:slug",
		contractRoute("unbindProjectModel"),
	),
];
