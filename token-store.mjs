// ESM entry for the shared Graph token-file read/write functions. The implementation lives in token-store.cjs;
// this file only re-exports it, so CJS and ESM consumers in the same process share one module instance.
// Usage (ESM): import { createTokenStore, refreshViaEndpoint } from "dsh-graph-mail/token-store.mjs";
// The package directory is wherever the plugin is installed, e.g. <DSH profile>/node_modules/dsh-graph-mail/.
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const TS = require("./token-store.cjs");

export const { API_VERSION, createTokenStore, refreshViaEndpoint, lockEnabled, TokenError, expiryOf, needsRefresh, TOKEN_URL, SWITCH_SUFFIX, DEFAULTS, EVENT_FIELDS, formatEvent } = TS;
export default TS;
