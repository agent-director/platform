import { testHandlers } from "../testing.ts";
import { userHandlers } from "./users.ts";

testHandlers(import.meta.filename, userHandlers, {
	createUser: {
		json: { login: "dave@example.com", display_name: "Dave Example" },
	},
	updateUser: { json: { platform_role: "operator" } },
});
