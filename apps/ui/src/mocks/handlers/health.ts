import { http } from "msw";
import { contractRoute } from "../route.ts";

export const healthHandlers = [http.get("/health", contractRoute("getHealth"))];
