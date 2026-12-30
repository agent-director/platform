import { testHandlers } from "../testing.ts";
import { projectHandlers } from "./projects.ts";

testHandlers(import.meta.filename, projectHandlers, {
	createProject: { json: { slug: "mobile-app", name: "Mobile app" } },
	updateProject: {
		json: { goals: "Move invoicing to the new ledger by June." },
	},
});
