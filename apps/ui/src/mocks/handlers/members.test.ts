import { testHandlers } from "../testing.ts";
import { memberHandlers } from "./members.ts";

testHandlers(import.meta.filename, memberHandlers, {
	putMember: { json: { role: "admin" } },
});
