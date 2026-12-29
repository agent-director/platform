import { testHandlers } from "../testing.ts";
import { healthHandlers } from "./health.ts";

testHandlers(import.meta.filename, healthHandlers);
