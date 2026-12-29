import { testHandlers } from "../testing.ts";
import { invitationHandlers } from "./invitations.ts";

testHandlers(import.meta.filename, invitationHandlers, {
	inviteMember: { json: { login: "dave@example.com", role: "member" } },
	withdrawInvitation: { json: { login: "dave@example.com" } },
});
