import { testHandlers } from "../testing.ts";
import { usageHandlers } from "./usage.ts";

const january = {
	range_start: "2026-01-01T00:00:00Z",
	range_end: "2026-01-31T00:00:00Z",
	granularity: "day",
} as const;

testHandlers(import.meta.filename, usageHandlers, {
	getProjectUsageCosts: { query: { ...january, group_by: ["logical_model"] } },
	getUsageCosts: {
		query: { ...january, group_by: ["project", "logical_model"] },
	},
});
