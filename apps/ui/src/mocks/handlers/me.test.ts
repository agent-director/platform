import { testHandlers } from "../testing.ts";
import { meHandlers } from "./me.ts";

testHandlers(import.meta.filename, meHandlers);
