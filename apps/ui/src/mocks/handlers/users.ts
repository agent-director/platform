import { http } from "msw";
import { contractRoute } from "../route.ts";

export const userHandlers = [
	http.get("/api/users", contractRoute("listUsers")),
	http.post("/api/users", contractRoute("createUser")),
	http.patch("/api/users/:user_id", contractRoute("updateUser")),
];
