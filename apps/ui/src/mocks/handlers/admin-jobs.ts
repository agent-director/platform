import { http } from "msw";
import { contractRoute } from "../route.ts";

/** An upload is a form with a file in the part `bundle`. */
async function refuseUpload(request: Request) {
	const [type] = (request.headers.get("content-type") ?? "").split(";");
	if (type?.trim().toLowerCase() !== "multipart/form-data") return "415";
	// Reading the request itself would lose the recording of the whole test file.
	const form = await request
		.clone()
		.formData()
		.catch(() => null);
	if (!form) return "400";
	return form.get("bundle") instanceof File ? undefined : "422";
}

export const adminJobHandlers = [
	http.post("/api/admin/exports", contractRoute("createExport")),
	http.post(
		"/api/admin/import-bundles",
		contractRoute("uploadImportBundle", { refuse: refuseUpload }),
	),
	http.post("/api/admin/imports", contractRoute("createImport")),
	http.get("/api/admin/jobs", contractRoute("listAdminJobs")),
	http.get("/api/admin/jobs/:job_id", contractRoute("getAdminJob")),
	http.post("/api/admin/jobs/:job_id/cancel", contractRoute("cancelAdminJob")),
	http.get(
		"/api/admin/jobs/:job_id/download",
		contractRoute("downloadExport", {
			download: ({ job_id }) => ({
				body: new TextEncoder().encode("age"),
				headers: {
					"content-type": "application/octet-stream",
					"content-disposition": `attachment; filename="export-${job_id}.tar.age"`,
					"cache-control": "no-store",
					"x-content-type-options": "nosniff",
				},
			}),
		}),
	),
];
