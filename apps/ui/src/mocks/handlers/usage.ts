import { http } from "msw";
import { contractRoute } from "../route.ts";

export const usageHandlers = [
	http.get("/api/budgets", contractRoute("listBudgets")),
	http.get("/api/catalog/models/:slug/budget", contractRoute("getModelBudget")),
	http.get("/api/catalog/models/:slug/quota", contractRoute("getModelQuota")),
	http.get("/api/usage/costs", contractRoute("getUsageCosts")),
	http.get(
		"/api/projects/:project_id/usage/costs",
		contractRoute("getProjectUsageCosts"),
	),
];
