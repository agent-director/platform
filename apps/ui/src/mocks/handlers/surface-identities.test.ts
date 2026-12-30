import { testHandlers } from "../testing.ts";
import { surfaceIdentityHandlers } from "./surface-identities.ts";

testHandlers(import.meta.filename, surfaceIdentityHandlers, {
	linkUserIdentity: { json: { surface: "slack", external_id: "U000EXAMPLE" } },
});
