import { http } from "msw";
import { contractRoute } from "../route.ts";

export const meHandlers = [http.get("/api/me", contractRoute("getMe"))];
