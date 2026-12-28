import { setupWorker } from "msw/browser";
import { handlers } from "./handlers.ts";

/** The mocks for a page in development. Its script is `public/mockServiceWorker.js`. */
export const worker = setupWorker(...handlers);
