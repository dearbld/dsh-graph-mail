"use strict";
// dsh-graph-mail — Microsoft Graph mail tools for DSH: read / send / manage / drafts / settings / sent read-back.
// Tokens: a local JSON file (default ~/.dsh/data/dsh-email/graph-tokens.json, mode 0600, auto-refresh).
// Override with config.tokenFile or env DSH_GRAPH_MAIL_TOKEN_FILE; see README "Authentication" for the device-code flow.
//
// Behavior:
// - Cancellation & deadlines: exec.signal is combined with a per-request deadline (readTimeoutMs 20000 /
//   writeTimeoutMs 30000) and passed to every fetch (including token refresh) and every 429 wait; each tool
//   declares timeoutMs (toolTimeoutMs 90000) as the outer host-level bound.
// - 429: GET reads retry up to maxReadRetries (3), each wait taken from Retry-After capped at maxRetryAfterMs
//   (30000), all within the deadline; non-GET (writes, outbound) never retry — the result is reported unknown.
// - List numbering is per session (sessionKey -> ids, max 50 sessions, oldest evicted). Write/outbound tools
//   accept only full ids (length > 60); #numbers and prefixes are rejected (strictIds).
// - move uses the new id from the response and updates the session cache; a moved table (old -> new, max 500)
//   redirects later uses of an old id to the new one without calling Graph.
// - Reading does not mark as read unless mark_read=true is explicit (markReadOnRead default false).
// - Outbound success says "submitted (HTTP 202), pending read-back"; list tools return items, write/outbound
//   tools return a tx receipt; graph_mail_sent_check is a read-only sent-mail read-back. Test transport is
//   injected only via config.testTransport.
// - Legacy rollback: perSessionCache=false, strictIds=false, markReadOnRead=true restore the old behavior
//   (structured fields, new tools, texts and the moved table are not switchable).
// - A GET with 2xx but an unreadable / non-object body, or a list body missing the value array, is an error
//   (never an empty list or "not found"). sent_check compares subjects trimmed, whitespace-collapsed,
//   case-insensitive; since is floored to whole seconds then relaxed by 5s and the echoed bound is the one used.
//   Forward read-back hints query by recipient only (whether forwards stay in the original conversation is unverified).
// - Token locking: the real file layer always goes through token-store.cjs (cross-process lock around refresh,
//   re-read under lock, pre-write CAS, atomic write). A switch file "<tokenfile>.nolock" turns locking off and
//   token-store falls back to the legacy unlocked path on every call; the plugin and external CLIs share the
//   same token file and the same switch. config.tokenFile (absolute path) points drills at a temp directory and
//   is required when testTransport provides no token source. A fake token source (testTransport exports
//   readToken/writeToken) uses the legacy in-memory path and touches no token file.
// - Safety: with testTransport and no token source, the resolved real path of config.tokenFile must not be the
//   production token file nor anywhere under ~/.dsh. Only explicit fields (fetch, readToken, writeToken, onResult)
//   are taken from a test transport module; extra exports (e.g. store) are ignored. Token-layer events reach the
//   log only via token-store formatEvent (field whitelist, never token values).
// - Error mapping: token-store controlled errors (lock-held, lock-io, lock-unsupported, lock-lost, conflict,
//   switch-io, mode) become GraphError("token") with a handling hint appended; the plugin never auto-retries
//   (conflict included: re-read, at most one later retry, then stop and report). tokenLockWaitMs defaults to the
//   shorter request deadline minus 2s so lock-held arrives before the request timeout.
const fs = require("node:fs");
const path = require("node:path");
const os = require("node:os");
const crypto = require("node:crypto");
const TS = require("./token-store.cjs");

const NAME = "dsh-graph-mail";
const TOKEN_FILE = process.env.DSH_GRAPH_MAIL_TOKEN_FILE || path.join(os.homedir(), ".dsh/data/dsh-email/graph-tokens.json");
const TOKEN_URL = "https://login.microsoftonline.com/common/oauth2/v2.0/token";
const GRAPH = "https://graph.microsoft.com/v1.0";
const notLoggedInText = (file) => `Not logged in: token file ${file} does not exist. Complete a Microsoft device-code flow first and save the tokens there (see README "Authentication").`;
// Token-layer events reach the log only through TS.formatEvent (field whitelist, no token values).
const TOKEN_NOTE = new Set(["lock-overdue", "lock-overdue-use-current", "lock-held", "lock-path-changed", "lock-unsupported", "lock-io", "lock-lost", "lock-info-fail", "cas-conflict", "refresh-retry", "refresh-recovered", "refresh-timeout", "read-fail", "mode-fixed", "dir-fsync-fail", "switch-io", "login-unlocked"]);
const tokenNoteLine = (e) => (e && typeof e === "object" && TOKEN_NOTE.has(e.type) ? "[" + NAME + "] token-layer " + TS.formatEvent(e) : null);
// Handling hints appended to token-store controlled errors (the plugin does not auto-retry).
const TOKEN_HINT = {
	"lock-held": "another process holds the token lock (probably refreshing): retry later; if it stays held for long, check that pid",
	"lock-io": "cannot open the token lock file: check permissions and disk of the token directory and lock file; no refresh until fixed",
	"lock-unsupported": "token locking is unavailable on this machine; no automatic fallback to unlocked. To use the legacy unlocked path, explicitly create the switch file graph-tokens.json.nolock",
	"lock-lost": "the token lock file was replaced or removed outside the protocol: check the token directory, then retry",
	conflict: "the token chain was just replaced by another writer (e.g. a fresh login), or the pre-write re-read failed, could not parse, or the file is gone: re-read first; at most one later retry, then stop and report if it still conflicts or cannot be read. The plugin does not auto-retry",
	"switch-io": "check permissions of the token directory and the switch file",
	mode: "token file permissions could not be verified as 600: check the token directory and file owner",
};
// Safety: a real-file test transport must not point back at production. Real path: realpath of the deepest
// existing ancestor, then re-append the rest (the file may not exist yet; unreadable ancestors are skipped upward).
const PROD_ROOT = path.join(os.homedir(), ".dsh");
function realish(p) {
	const rest = [];
	let cur = path.resolve(p);
	for (;;) {
		try {
			return path.join(fs.realpathSync.native(cur), ...rest);
		} catch {
			const up = path.dirname(cur);
			if (up === cur) return path.join(cur, ...rest);
			rest.unshift(path.basename(cur));
			cur = up;
		}
	}
}
function assertTestTokenFile(tokenFile, file) {
	const inside = (x, root) => x === root || x.startsWith(root + path.sep);
	const real = realish(tokenFile);
	if (real === realish(TOKEN_FILE) || inside(real, realish(PROD_ROOT)) || inside(path.resolve(tokenFile), PROD_ROOT)) throw new Error(`[${NAME}] config.tokenFile for a real-file test transport must not point at the production token file or anywhere under ~/.dsh (resolved: ${real}): ${file}`);
}

const DEFAULTS = Object.freeze({
	readTimeoutMs: 20000, // per-request deadline for reads (total including 429 retries and waits)
	writeTimeoutMs: 30000, // per-request deadline for writes and outbound
	toolTimeoutMs: 90000, // outer tool bound declared to the host timeout policy
	maxReadRetries: 3,
	maxRetryAfterMs: 30000,
	perSessionCache: true, // legacy false: one shared cache
	strictIds: true, // legacy false: writes accept #numbers and prefixes
	markReadOnRead: false, // legacy true: reading marks as read
});
const MAX_SESSIONS = 50;
const MAX_MOVED = 500;
const NO_AGENT = "__noagent__";
const SHARED = "__shared__";
const OUTBOUND = new Set(["send", "reply", "forward", "send_draft"]);
const SENT_CHECK_DEFAULT_MS = 2 * 3600 * 1000;
const SINCE_SLACK_MS = 5000; // sentDateTime has second precision; relax 5s for clock skew
const HOW_FULL_ID = "Use the full id (the whole string, length > 60): list with graph_mail_list / graph_mail_unread / graph_mail_search (inbox) or graph_mail_drafts (drafts) and copy the whole string after \"id: \" at end of line; or read with graph_mail_read and take the \"ID:\" line.";

function readConfig(raw) {
	const c = raw && typeof raw === "object" ? raw : {};
	const pos = (k) => (Number.isFinite(c[k]) && c[k] > 0 ? c[k] : DEFAULTS[k]);
	const bool = (k) => (typeof c[k] === "boolean" ? c[k] : DEFAULTS[k]);
	return {
		readTimeoutMs: pos("readTimeoutMs"),
		writeTimeoutMs: pos("writeTimeoutMs"),
		toolTimeoutMs: pos("toolTimeoutMs"),
		maxReadRetries: Number.isInteger(c.maxReadRetries) && c.maxReadRetries >= 0 ? c.maxReadRetries : DEFAULTS.maxReadRetries,
		maxRetryAfterMs: Number.isFinite(c.maxRetryAfterMs) && c.maxRetryAfterMs >= 0 ? c.maxRetryAfterMs : DEFAULTS.maxRetryAfterMs,
		perSessionCache: bool("perSessionCache"),
		strictIds: bool("strictIds"),
		markReadOnRead: bool("markReadOnRead"),
		testTransport: typeof c.testTransport === "string" && c.testTransport ? c.testTransport : null,
		tokenFile: c.tokenFile === undefined || c.tokenFile === null ? null : c.tokenFile, // validated as absolute in apply
		// Lock wait cap: default is the shorter of the read/write request deadlines minus 2s (at least 1s),
		// so a failed lock wait returns the mapped lock-held text before the request timeout can mask it.
		tokenLockWaitMs: Number.isFinite(c.tokenLockWaitMs) && c.tokenLockWaitMs > 0 ? c.tokenLockWaitMs : Math.max(1000, Math.min(pos("readTimeoutMs"), pos("writeTimeoutMs")) - 2000),
	};
}

// Real transport: global fetch + the real file layer (used when testTransport is not set).
// Token read/write, refresh, locking and the switch all belong to token-store (store).
function realTransport(tokenFile, onEvent, lockWaitMs) {
	return {
		fetch: (url, init) => globalThis.fetch(url, init),
		store: TS.createTokenStore({ file: tokenFile, onEvent, lockWaitMs }),
	};
}
// Test transport: config.testTransport gives the absolute path of a CJS module exporting fetch (optional onResult
// observer hook), with exactly one of two token-source wirings:
//   1. exports both readToken and writeToken = fake token source, legacy in-memory path, touches no token file;
//   2. exports neither = real file layer (via token-store); config.tokenFile is then required (temp dir, never production).
// Only the explicit fields are taken into the transport; extra exports (e.g. store) are ignored so they cannot
// bypass the fake source or the real file layer.
function loadTestTransport(file, tokenFile, onEvent, lockWaitMs) {
	if (!path.isAbsolute(file)) throw new Error(`[${NAME}] config.testTransport must be an absolute path: ${file}`);
	const m = require(file);
	if (typeof m.fetch !== "function") throw new Error(`[${NAME}] testTransport is missing fetch(): ${file}`);
	const hasR = typeof m.readToken === "function";
	const hasW = typeof m.writeToken === "function";
	if (hasR !== hasW) throw new Error(`[${NAME}] testTransport must export both readToken and writeToken (fake token source) or neither (real file layer): ${file}`);
	const onResult = typeof m.onResult === "function" ? m.onResult : undefined;
	if (hasR) return { fetch: m.fetch, readToken: m.readToken, writeToken: m.writeToken, onResult };
	if (!tokenFile) throw new Error(`[${NAME}] testTransport without a token source requires config.tokenFile pointing at a temporary token file: ${file}`);
	assertTestTokenFile(tokenFile, file);
	return { fetch: m.fetch, onResult, store: TS.createTokenStore({ file: tokenFile, onEvent, lockWaitMs }) };
}

class GraphError extends Error {
	// code: http | throttled | timeout | aborted | network | token | badbody (2xx with unreadable or wrong-shaped body)
	constructor(code, message, extra = {}) {
		super(message);
		this.code = code;
		if (extra.status !== undefined) this.status = extra.status;
		if (extra.body !== undefined) this.body = extra.body;
	}
}
const errMsg = (e) => (e && e.message ? e.message : String(e));
const sha256 = (s) => crypto.createHash("sha256").update(String(s), "utf8").digest("hex");
const addrs = (rs) => (rs || []).map((r) => r && r.emailAddress && r.emailAddress.address).filter(Boolean);
// Subject normalization: trim, collapse whitespace, case-insensitive.
const normSubject = (s) => String(s ?? "").trim().replace(/\s+/g, " ").toLowerCase();
// List bodies must carry a value array; missing = unreadable body error, never an empty list or "not found".
function listOf(j) {
	if (!j || !Array.isArray(j.value)) throw new GraphError("badbody", "Graph response body is missing the value array (unreadable; not treated as an empty list or 'not found')");
	return j.value;
}
// The host requires lossless JSON return values: drop undefined fields.
function compact(v) {
	if (Array.isArray(v)) return v.filter((x) => x !== undefined).map(compact);
	if (v && typeof v === "object") {
		const o = {};
		for (const [k, x] of Object.entries(v)) if (x !== undefined) o[k] = compact(x);
		return o;
	}
	return v;
}
function retryAfterMs(h) {
	if (h == null || h === "") return 3000; // legacy default 3s
	const n = Number(h);
	if (Number.isFinite(n) && n >= 0) return n * 1000;
	const d = Date.parse(h);
	return Number.isFinite(d) ? Math.max(0, d - Date.now()) : 3000;
}
function sleep(ms, signal) {
	return new Promise((resolve, reject) => {
		if (signal.aborted) return reject(signal.reason);
		const onAbort = () => {
			clearTimeout(t);
			reject(signal.reason);
		};
		const t = setTimeout(() => {
			signal.removeEventListener("abort", onAbort);
			resolve();
		}, ms);
		signal.addEventListener("abort", onAbort, { once: true });
	});
}

// Graph client: one deadline per request, combined with the caller signal; token refresh is under the same bound.
function makeGraph(T, cfg) {
	async function refreshAndSave(t, signal) {
		const body = new URLSearchParams({ client_id: t.clientId, grant_type: "refresh_token", refresh_token: t.refreshToken, scope: t.scope });
		const r = await T.fetch(TOKEN_URL, { method: "POST", body, signal });
		const j = await r.json().catch(() => ({}));
		if (!j || !j.access_token) throw new GraphError("token", "token refresh failed: " + String((j && (j.error_description || j.error)) || "").slice(0, 120));
		const nt = { ...t, accessToken: j.access_token, refreshToken: j.refresh_token ?? t.refreshToken, expiresAt: Date.now() + (j.expires_in ?? 3600) * 1000 };
		T.writeToken(nt);
		return j.access_token;
	}
	// Real file layer via token-store (lock, re-read, CAS, atomic write; with the switch file present it takes the
	// legacy unlocked path). TokenError becomes GraphError("token"); "absent" keeps the not-logged-in text; other
	// controlled errors get a handling hint (TOKEN_HINT), no auto-retry; deadlines/cancellation stay with request()'s stop().
	async function storeToken(signal) {
		try {
			return await T.store.getAccessToken({ signal, refresh: (t, s) => TS.refreshViaEndpoint(t, { fetch: T.fetch, signal: s }) });
		} catch (e) {
			if (e instanceof TS.TokenError) throw new GraphError("token", e.code === "absent" ? notLoggedInText(T.store.file) : e.message + (TOKEN_HINT[e.code] ? "; " + TOKEN_HINT[e.code] : ""));
			throw e;
		}
	}
	async function accessToken(signal) {
		if (T.store) return storeToken(signal);
		const t = T.readToken();
		if (!t) throw new GraphError("token", notLoggedInText(cfg.tokenFile || TOKEN_FILE));
		const expAt = t.expiresAt || (t.obtainedAt ? Date.parse(t.obtainedAt) + (t.expiresIn || 3599) * 1000 : 0); // legacy format fallback (obtainedAt + expiresIn)
		if (expAt && Date.now() > expAt - 120000) return refreshAndSave(t, signal);
		return t.accessToken;
	}
	// o: { method, payload, signal (caller), onDispatch (called once before the main request is handed to fetch) }
	async function request(p, o = {}) {
		const method = o.method || "GET";
		const isRead = method === "GET";
		const limit = isRead ? cfg.readTimeoutMs : cfg.writeTimeoutMs;
		const deadline = AbortSignal.timeout(limit);
		const caller = o.signal;
		const signal = caller ? AbortSignal.any([caller, deadline]) : deadline;
		const stop = (cause) => {
			if (caller && caller.aborted) return new GraphError("aborted", "Request cancelled (caller cancellation or host timeout)");
			if (deadline.aborted) return new GraphError("timeout", `Request timed out (deadline ${limit}ms)`);
			return new GraphError("network", "Network error: " + errMsg(cause));
		};
		const t0 = Date.now();
		for (let attempt = 0; ; attempt++) {
			if (signal.aborted) throw stop();
			let tok;
			try {
				tok = await accessToken(signal);
			} catch (e) {
				if (signal.aborted) throw stop(e);
				if (e instanceof GraphError) throw e;
				throw new GraphError("token", "Failed to get token: " + errMsg(e));
			}
			if (signal.aborted) throw stop();
			if (o.onDispatch) o.onDispatch(); // dispatch marker: errors after this point count as "already sent"
			let res;
			try {
				res = await T.fetch(GRAPH + p, { method, headers: { Authorization: "Bearer " + tok, "Content-Type": "application/json" }, body: o.payload ? JSON.stringify(o.payload) : undefined, signal });
			} catch (e) {
				throw stop(e);
			}
			if (res.status === 429) {
				if (!isRead || attempt >= cfg.maxReadRetries) throw new GraphError("throttled", `Graph 429 throttled (${isRead ? `read retried ${attempt} time(s)` : "writes and outbound are not retried"})`, { status: 429 });
				const wait = Math.min(retryAfterMs(res.headers.get("Retry-After")), cfg.maxRetryAfterMs);
				const left = limit - (Date.now() - t0);
				if (wait >= left) throw new GraphError("throttled", `Graph 429 throttled: wait ${wait}ms exceeds the remaining deadline ${Math.max(0, left)}ms (retried ${attempt} time(s))`, { status: 429 });
				try {
					await sleep(wait, signal);
				} catch (e) {
					throw stop(e);
				}
				continue;
			}
			let j = null;
			let bodyErr = null;
			try {
				j = await res.json();
			} catch (e) {
				bodyErr = e; // non-GET without a body (sendMail 202) stays null
			}
			if (!res.ok) throw new GraphError("http", "Graph " + res.status + ": " + JSON.stringify(j).slice(0, 160), { status: res.status, body: j });
			// GET with 2xx but an unreadable body (deadline/cancellation cut it) or a non-object: error, never empty.
			if (isRead && (bodyErr || j === null || typeof j !== "object" || Array.isArray(j))) {
				if (signal.aborted) throw stop(bodyErr);
				throw new GraphError("badbody", `Graph ${res.status} response body unreadable (${bodyErr ? errMsg(bodyErr).slice(0, 80) : "not a JSON object"}); not treated as empty`);
			}
			return { status: res.status, body: j };
		}
	}
	const get = async (p, signal) => (await request(p, { signal })).body;
	return { request, get };
}

const fmtLine = (m, i) => `#${i + 1} [${(m.receivedDateTime || "").slice(5, 16).replace("T", " ")}]${m.isRead === false ? " ✉new" : " "} ${(m.from?.emailAddress?.address || "?").padEnd(32)} | ${(m.subject || "(no subject)").slice(0, 46)} | id: ${m.id}`;

// Transaction phase: main request never dispatched = not_sent; after dispatch, 4xx (non-429) with an error body = failed;
// everything else (cancellation, timeout, network error, 429, 5xx) = unknown.
function phaseOf(e, st) {
	if (!st.dispatched) return "not_sent";
	if (e && e.code === "http" && e.status >= 400 && e.status < 500 && e.body && typeof e.body === "object") return "failed";
	return "unknown";
}
function phaseHint(phase, op, status) {
	if (phase === "not_sent") return "(not sent: the request never left; the platform did not receive it — fix and retry)";
	if (phase === "failed") return `(platform rejected: HTTP ${status}, see the error body; not executed)`;
	if (OUTBOUND.has(op)) return "(result unknown: the request was sent and the platform may have accepted it. Do not resend; read back with graph_mail_sent_check first)";
	return "(result unknown: the request was sent and the platform may have executed it; read back to verify before deciding — do not retry blindly)";
}
function submittedText(status, tx, line) {
	// Replies and draft sends query by conversation; forwards query by recipient only (whether a forward stays in
	// the original conversation is unverified); new sends query by recipient + subject.
	const how = tx.op === "forward" ? `to="${(tx.to || [])[0] || ""}"` : tx.conversationId ? `conversation_id="${tx.conversationId}"` : `to="${(tx.to || [])[0] || ""}", subject="${tx.subject || ""}"`;
	return `Submitted (HTTP ${status}), pending read-back ${line}\nThe platform accepted the request but it is not confirmed yet; read back with graph_mail_sent_check (${how}). Until it matches, do not treat it as sent and do not resend.`;
}

module.exports = {
	name: NAME,
	inject: ["tools"],
	// For drill assertions on the log whitelist only: the category table and the log-line shape (no token values).
	tokenNote: Object.freeze({ types: Object.freeze([...TOKEN_NOTE]), line: tokenNoteLine }),
	apply(ctx, config) {
		const cfg = readConfig(config);
		if (cfg.tokenFile !== null && (typeof cfg.tokenFile !== "string" || !path.isAbsolute(cfg.tokenFile))) throw new Error(`[${NAME}] config.tokenFile must be an absolute path: ${cfg.tokenFile}`);
		const onTokenEvent = (e) => {
			const s = tokenNoteLine(e);
			if (s) ctx.logger.info(s);
		};
		const T = cfg.testTransport ? loadTestTransport(cfg.testTransport, cfg.tokenFile, onTokenEvent, cfg.tokenLockWaitMs) : realTransport(cfg.tokenFile || TOKEN_FILE, onTokenEvent, cfg.tokenLockWaitMs);
		// Startup log lock state: an unreadable switch file (switch-io) must not crash assembly; report it as is,
		// and calls return the mapped error text.
		const lockState = () => {
			try {
				return T.store.lockEnabled() ? "on" : "off (switch file present)";
			} catch (e) {
				return "switch file unreadable (" + ((e && e.errno) || "unknown error") + "; calls will fail, no refresh)";
			}
		};
		const graph = makeGraph(T, cfg);

		// ── List-numbering cache: sessionKey -> ids (perSessionCache=false shares one key = legacy behavior) ──
		const cache = new Map();
		const keyOf = (exec) => (cfg.perSessionCache ? (exec && exec.agent && exec.agent.id) ?? NO_AGENT : SHARED);
		const remember = (exec, ids) => {
			const k = keyOf(exec);
			cache.delete(k);
			cache.set(k, ids);
			while (cache.size > MAX_SESSIONS) cache.delete(cache.keys().next().value);
		};
		const recall = (exec) => cache.get(keyOf(exec)) || [];
		// ── Moved table: old id -> new id (max 500 entries, oldest evicted) ──
		const moved = new Map();
		const noteMoved = (oldId, newId) => {
			moved.delete(oldId);
			moved.set(oldId, newId);
			while (moved.size > MAX_MOVED) moved.delete(moved.keys().next().value);
		};
		const chaseMoved = (id) => {
			let cur = id;
			for (let hop = 0; hop < 20 && moved.has(cur); hop++) cur = moved.get(cur);
			return cur === id ? null : cur;
		};

		const idHint = cfg.strictIds ? "full id (#numbers and prefixes rejected)" : "#number or full id";
		const reg = (name, description, params, run) =>
			ctx.tools.register({
				name,
				description,
				timeoutMs: cfg.toolTimeoutMs,
				parameters: { type: "object", properties: params, required: params.__req || [] },
				// output must provide {schema, render} (host requirement).
				output: {
					schema: { type: "object", additionalProperties: true, properties: { ok: { type: "boolean" }, text: { type: "string" } }, required: ["ok", "text"] },
					render: (_a, v) => [{ type: "text", text: v && typeof v.text === "string" ? v.text : JSON.stringify(v) }],
				},
				async execute(args, exec) {
					let value;
					try {
						const r = await run(args || {}, exec || {});
						value = typeof r === "string" ? { ok: true, text: r } : { ok: true, ...r };
					} catch (e) {
						value = { ok: false, text: "❌ " + errMsg(e), ...(e && e.extra) };
					}
					value = compact(value);
					if (typeof T.onResult === "function") {
						try {
							T.onResult({ tool: name, agentId: exec?.agent?.id, callId: exec?.callId, value });
						} catch {}
					}
					return value;
				},
			});
		// Write/outbound tools: always emit tx. body(a, exec, tx, send) fills tx fields and sets phase on success;
		// send issues the main request (with the dispatch marker).
		const txReg = (name, op, description, params, body) =>
			reg(name, description, params, async (a, exec) => {
				const tx = { phase: "not_sent", op };
				const st = { dispatched: false, at: undefined };
				const send = (p, method, payload) =>
					graph.request(p, {
						method,
						payload,
						signal: exec.signal,
						onDispatch: () => {
							st.dispatched = true;
							st.at = new Date().toISOString();
						},
					});
				try {
					const r = await body(a, exec, tx, send);
					if (OUTBOUND.has(op) && st.at) tx.submittedAt = st.at;
					return typeof r === "string" ? { ok: true, text: r, tx } : { ok: true, ...r, tx };
				} catch (e) {
					tx.phase = phaseOf(e, st);
					if (e && e.status !== undefined) tx.httpStatus = e.status;
					if (OUTBOUND.has(op) && st.at) tx.submittedAt = st.at;
					tx.error = errMsg(e).slice(0, 300);
					return { ok: false, text: "❌ " + errMsg(e) + "\n" + phaseHint(tx.phase, op, tx.httpStatus), tx, ...(e && e.extra) };
				}
			});

		// id resolution: cls = read (read, attachments) | write (writes, outbound)
		const resolveId = async (raw, exec, cls) => {
			const sid = String(raw == null ? "" : raw).trim().replace(/^#/, "").trim();
			const strictWrite = cfg.strictIds && cls === "write";
			if (!sid) throw new Error("id is required (" + (strictWrite ? "full id" : "list #number or full id") + ")");
			let mid;
			if (/^\d+$/.test(sid)) {
				if (strictWrite) throw new Error(`Write/outbound tools do not accept #numbers (got "${String(raw).trim()}"). ${HOW_FULL_ID}`);
				const ids = recall(exec);
				mid = ids[parseInt(sid, 10) - 1];
				if (!mid) throw new Error("Number " + sid + " is not in " + (cfg.perSessionCache ? "this session's " : "") + "latest list (cache has " + ids.length + " entries) — run graph_mail_list / unread / search first, then use the #number");
			} else if (sid.length > 60) mid = sid; // full id taken as is
			else {
				if (cfg.strictIds) throw new Error(`Id prefixes are not accepted (got ${sid.length} chars): ids in one mailbox share long common prefixes, so a prefix can hit a different message. ${HOW_FULL_ID}`);
				// Legacy behavior: two-round prefix lookup — cache, then a fresh pull of 50 messages.
				mid = recall(exec).find((x) => x.startsWith(sid)) || null;
				if (!mid) {
					const l = await graph.get(`/me/messages?$top=50&$select=id&$orderby=receivedDateTime desc`, exec.signal);
					mid = listOf(l).map((m) => m.id).find((x) => x.startsWith(sid)) || null;
				}
				if (!mid) throw new Error("Prefix \"" + sid + "\" did not match the latest 50 messages — list first, then use the #number");
			}
			const nid = chaseMoved(mid);
			if (nid) {
				const e = new Error(`This message was moved; the new ID is ${nid} (the old ID is invalid; Graph was not called this time — use the new ID)`);
				e.extra = { movedTo: nid };
				throw e;
			}
			return mid;
		};
		const enc = encodeURIComponent;
		const listOut = (exec, v, empty) => {
			remember(exec, v.map((m) => m.id));
			return {
				text: v.map(fmtLine).join("\n") || empty,
				items: v.map((m, i) => ({ n: i + 1, id: m.id, subject: m.subject ?? "", from: m.from?.emailAddress?.address, at: m.receivedDateTime, isRead: m.isRead })),
			};
		};

		// ── Read tools ──
		reg("graph_mail_list", "List recent messages across all folders (not just the inbox; the containing folder of each message is not returned). n defaults to 10, max 50. #numbers refer only to this session's most recent list; write and outbound tools require full ids.", { n: { type: "number" } }, async (a, exec) => {
			const j = await graph.get(`/me/messages?$top=${Math.min(parseInt(a.n || 10, 10) || 10, 50)}&$select=id,subject,from,receivedDateTime,isRead&$orderby=receivedDateTime desc`, exec.signal);
			return listOut(exec, listOf(j), "(no messages)");
		});
		reg("graph_mail_unread", "List unread messages only (leading #number for read; full id at end of line)", {}, async (_a, exec) => {
			const j = await graph.get(`/me/messages?$top=20&$select=id,subject,from,receivedDateTime,isRead&$filter=isRead eq false&$orderby=receivedDateTime desc`, exec.signal);
			return listOut(exec, listOf(j), "(no unread)");
		});
		reg("graph_mail_read", "Read one message in full (does not mark as read by default). args: id = leading #number from a list (this session only) or a full message id; mark_read=true to mark as read", { id: { type: "string" }, mark_read: { type: "boolean" } }, async (a, exec) => {
			if (!a.id) throw new Error("id is required (leading #number from a list, e.g. \"3\", or a full id)");
			const mid = await resolveId(a.id, exec, "read");
			const j = await graph.get(`/me/messages/${enc(mid)}?$select=id,conversationId,subject,from,receivedDateTime,body,toRecipients`, exec.signal);
			const wantMark = a.mark_read === true || (cfg.markReadOnRead && a.mark_read !== false);
			let marked = false;
			let note = "";
			if (wantMark) {
				try {
					await graph.request(`/me/messages/${enc(mid)}`, { method: "PATCH", payload: { isRead: true }, signal: exec.signal });
					marked = true;
				} catch (e) {
					if (a.mark_read === true) note = "\n(mark-read failed: " + errMsg(e) + ")";
				}
			}
			const id = j.id || mid;
			return {
				text: `Subject: ${j.subject}\nFrom: ${j.from?.emailAddress?.address} | ${j.receivedDateTime}\nTo: ${addrs(j.toRecipients).join(", ")}\nID: ${id}\nConversation ID: ${j.conversationId || "?"}${marked ? "\n(marked as read)" : ""}${note}\n──────\n${(j.body?.content || "").replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim().slice(0, 3000)}`,
				id,
				conversationId: j.conversationId,
				markedRead: marked,
			};
		});
		reg("graph_mail_search", "Search messages (subject + body full text; leading #number for read, full id at end of line). args: q = keywords, n = count", { q: { type: "string" }, n: { type: "number" } }, async (a, exec) => {
			if (!a.q) throw new Error("q is required");
			const qq = String(a.q).replace(/'/g, "''");
			const j = await graph.get(`/me/messages?$top=${Math.min(parseInt(a.n || 10, 10) || 10, 25)}&$select=id,subject,from,receivedDateTime,isRead&$search="${encodeURIComponent(qq)}"`, exec.signal);
			return listOut(exec, listOf(j), "(no matches)");
		});
		reg("graph_mail_whoami", "Verify the Graph token and account", {}, async (_a, exec) => {
			const j = await graph.get("/me?$select=displayName,userPrincipalName", exec.signal);
			return `✅ token valid · account: ${j.userPrincipalName || j.displayName}`;
		});
		reg("graph_mail_folders", "List mail folders (name / total / unread; for move)", {}, async (_a, exec) => {
			const j = await graph.get(`/me/mailFolders?$top=50&$select=id,displayName,totalItemCount,unreadItemCount`, exec.signal);
			return listOf(j).map((f) => `${f.displayName} | total ${f.totalItemCount} | unread ${f.unreadItemCount}`).join("\n");
		});
		reg("graph_mail_attachments", "List message attachments (name / size / type). args: id = #number (this session only) or full id", { id: { type: "string" } }, async (a, exec) => {
			const mid = await resolveId(a.id, exec, "read");
			const j = await graph.get(`/me/messages/${enc(mid)}/attachments?$select=id,name,size,contentType`, exec.signal);
			const v = listOf(j);
			return v.length ? v.map((x, i) => `#${i + 1} ${x.name} | ${(x.size / 1024).toFixed(0)}KB | ${x.contentType}`).join("\n") : "(no attachments)";
		});
		reg("graph_mail_drafts", "List drafts (full id at end of line; send_draft accepts full ids only)", {}, async (_a, exec) => {
			const j = await graph.get(`/me/mailFolders/drafts/messages?$top=10&$select=id,subject,toRecipients,lastModifiedDateTime`, exec.signal);
			const v = listOf(j);
			if (cfg.perSessionCache) remember(exec, v.map((m) => m.id)); // draft lists also enter the session cache; #numbers refer to this session's latest list
			return {
				text: v.length ? v.map((m, i) => `#${i + 1} [${(m.lastModifiedDateTime || "").slice(5, 16)}] → ${addrs(m.toRecipients).join(",") || "(no recipients)"} | ${m.subject || "(no subject)"} | id: ${m.id}`).join("\n") : "(no drafts)",
				items: v.map((m, i) => ({ n: i + 1, id: m.id, subject: m.subject ?? "", to: addrs(m.toRecipients), at: m.lastModifiedDateTime })),
			};
		});
		reg("graph_mail_settings", "Read mailbox settings (time zone / language / automatic replies status)", {}, async (_a, exec) => {
			const j = await graph.get("/me/mailboxSettings", exec.signal);
			return `Time zone: ${j.timeZone || "?"}\nLanguage: ${j.language?.locale || j.language?.displayName || "?"}\nAutomatic replies: ${j.automaticRepliesSetting?.status || "?"}\n(Some settings have limited API support on personal accounts; verify against actual behavior.)`;
		});
		// Read-only read-back: query Sent Items (zero writes). Real Graph support for the sentDateTime + conversationId
		// combined filter is unverified; the client re-filters locally.
		reg(
			"graph_mail_sent_check",
			"Read back sent mail (read-only, zero writes): query the Sent Items folder by conversation_id, recipient, subject and time window; returns matches and sent ids. args: conversation_id?, to? (single address only), subject? (case-insensitive, whitespace collapsed), since? (ISO; default two hours ago; floored to whole seconds then relaxed by 5s), txid? (pass-through), n? (default 25, max 50). Provide at least conversation_id or one of to/subject. A conversation id is shared by the whole thread: replies and forwards in the same conversation all match, so it cannot identify a single send on its own",
			{ conversation_id: { type: "string" }, to: { type: "string" }, subject: { type: "string" }, since: { type: "string" }, txid: { type: "string" }, n: { type: "number" } },
			async (a, exec) => {
				const conv = a.conversation_id ? String(a.conversation_id).trim() : "";
				const to = a.to ? String(a.to).trim() : "";
				const subject = a.subject != null && a.subject !== "" ? String(a.subject).trim() : "";
				if (!conv && !to && !subject) throw new Error("provide conversation_id or at least one of to/subject");
				// to is compared as one whole address: commas, semicolons or whitespace (multiple addresses, stray
				// separators, duplicates) can never match and "not found" would be misread as "not sent" — reject as a
				// parameter error (ok:false) without querying.
				if (/[,;\s]/.test(to)) throw new Error("to accepts a single address only (no commas, semicolons or whitespace); query multiple recipients one by one");
				let sinceMs = Date.now() - SENT_CHECK_DEFAULT_MS;
				if (a.since) {
					sinceMs = Date.parse(String(a.since));
					if (!Number.isFinite(sinceMs)) throw new Error("since must be an ISO time (e.g. 2026-10-23T06:00:00Z)");
				}
				sinceMs = Math.floor(sinceMs / 1000) * 1000 - SINCE_SLACK_MS; // one lower bound for the server filter, the local comparison and the echo
				const since = new Date(sinceMs).toISOString();
				const n = Math.min(Math.max(parseInt(a.n || 25, 10) || 25, 1), 50);
				const query = { conversation_id: conv || undefined, to: to || undefined, subject: subject || undefined, since, n, txid: a.txid || undefined };
				let filter = `sentDateTime ge ${since}`;
				if (conv) filter += ` and conversationId eq '${conv.replace(/'/g, "''")}'`;
				const j = await graph.get(`/me/mailFolders/sentitems/messages?$top=${n}&$select=id,subject,toRecipients,sentDateTime,conversationId&$filter=${encodeURIComponent(filter)}`, exec.signal);
				const all = listOf(j); // missing value array = error: an unreadable query is never "not found"
				const lc = to.toLowerCase();
				const ns = normSubject(subject);
				const matches = all
					.filter((m) => (!conv || m.conversationId === conv) && (!to || addrs(m.toRecipients).some((x) => x.toLowerCase() === lc)) && (!subject || normSubject(m.subject) === ns) && (!m.sentDateTime || Date.parse(m.sentDateTime) >= sinceMs))
					.sort((x, y) => String(y.sentDateTime || "").localeCompare(String(x.sentDateTime || "")))
					.map((m) => ({ id: m.id, conversationId: m.conversationId, subject: m.subject ?? "", to: addrs(m.toRecipients), sentDateTime: m.sentDateTime }));
				const truncated = Boolean(j["@odata.nextLink"]);
				const head = matches.length ? `✅ Sent Items: ${matches.length} match(es) (since ${since})` : `Not found: no match in Sent Items since ${since} (checked ${all.length} message(s))`;
				const lines = matches.map((m, i) => `#${i + 1} [${m.sentDateTime || "?"}] → ${m.to.join(",")} | ${m.subject} | id: ${m.id} | conversation ${m.conversationId}`);
				return { text: [head, ...lines, ...(truncated ? [`(more than ${n} results; some may be missed: narrow since or pass conversation_id)`] : [])].join("\n"), found: matches.length > 0, matches, query, truncated };
			},
		);

		// ── Write tools (the response itself proves the result = confirmed) ──
		txReg("graph_mail_mark", "mark", `Mark read/unread (without reading the body). args: id=${idHint}, state=read|unread`, { id: { type: "string" }, state: { type: "string" } }, async (a, exec, tx, send) => {
			const mid = await resolveId(a.id, exec, "write");
			const isRead = String(a.state || "read").toLowerCase() !== "unread";
			tx.messageId = mid;
			const r = await send(`/me/messages/${enc(mid)}`, "PATCH", { isRead });
			tx.phase = "confirmed";
			tx.httpStatus = r.status;
			return `✅ Marked as "${isRead ? "read" : "unread"}"`;
		});
		txReg("graph_mail_delete", "delete", `Delete a message (default soft delete → Deleted Items, recoverable; hard=true permanently deletes). args: id=${idHint}, hard?`, { id: { type: "string" }, hard: { type: "boolean" } }, async (a, exec, tx, send) => {
			const mid = await resolveId(a.id, exec, "write");
			tx.messageId = mid;
			const r = a.hard === true ? await send(`/me/messages/${enc(mid)}/permanentDelete`, "POST") : await send(`/me/messages/${enc(mid)}`, "DELETE");
			tx.phase = "confirmed";
			tx.httpStatus = r.status;
			return a.hard === true ? "✅ Permanently deleted" : "✅ Moved to Deleted Items (recoverable)";
		});
		txReg("graph_mail_move", "move", `Move a message to a folder (the id changes after a move; the new id is returned). args: id=${idHint}, folder = folder display name (e.g. Archive/Junk Email) or id`, { id: { type: "string" }, folder: { type: "string" } }, async (a, exec, tx, send) => {
			if (!a.folder) throw new Error("folder is required (run graph_mail_folders to see names)");
			const mid = await resolveId(a.id, exec, "write");
			tx.previousId = mid;
			let fid = a.folder;
			if (String(fid).length < 60) {
				const fl = await graph.get(`/me/mailFolders?$top=50&$select=id,displayName`, exec.signal);
				const hit = listOf(fl).find((f) => f.displayName === a.folder || f.id === a.folder);
				if (!hit) throw new Error("Folder \"" + a.folder + "\" not found — run graph_mail_folders for available names");
				fid = hit.id;
			}
			const r = await send(`/me/messages/${enc(mid)}/move`, "POST", { destinationId: fid });
			tx.httpStatus = r.status;
			const nid = r.body && r.body.id;
			if (!nid) {
				tx.phase = "unknown";
				tx.error = "move response missing the new id";
				return { ok: false, text: `❌ Move request accepted (HTTP ${r.status}) but the response has no new id — result unknown; list to verify first` };
			}
			tx.phase = "confirmed";
			tx.messageId = nid;
			if (r.body.conversationId) tx.conversationId = r.body.conversationId;
			if (nid !== mid) {
				noteMoved(mid, nid);
				const ids = recall(exec);
				const i = ids.indexOf(mid);
				if (i >= 0) ids[i] = nid; // update the session cache (old -> new)
			}
			return { text: `✅ Moved to "${a.folder}" | new ID: ${nid}\n(The old ID is now invalid; use the new ID from now on)`, id: nid, previousId: mid };
		});
		txReg("graph_mail_flag", "flag", `Flag / unflag a message. args: id=${idHint}, on=true|false`, { id: { type: "string" }, on: { type: "boolean" } }, async (a, exec, tx, send) => {
			const mid = await resolveId(a.id, exec, "write");
			tx.messageId = mid;
			const r = await send(`/me/messages/${enc(mid)}`, "PATCH", { flag: { flagStatus: a.on === false ? "notFlagged" : "flagged" } });
			tx.phase = "confirmed";
			tx.httpStatus = r.status;
			return `✅ ${a.on === false ? "Unflagged" : "Flagged"}`;
		});
		txReg("graph_mail_draft", "draft", "Create a draft (not sent). args: to, subject, body; returns the full draft id", { to: { type: "string" }, subject: { type: "string" }, body: { type: "string" } }, async (a, _exec, tx, send) => {
			const content = a.body || "";
			Object.assign(tx, { to: a.to ? [String(a.to)] : [], subject: a.subject || "", bodySha256: sha256(content) });
			const r = await send("/me/messages", "POST", { subject: a.subject || "", body: { contentType: "Text", content }, toRecipients: a.to ? [{ emailAddress: { address: a.to } }] : [], isDraft: true });
			tx.httpStatus = r.status;
			const j = r.body || {};
			if (!j.id) {
				tx.phase = "unknown";
				tx.error = "create-draft response missing id";
				return { ok: false, text: `❌ Create-draft request accepted (HTTP ${r.status}) but the response has no id — result unknown; check graph_mail_drafts first, do not recreate` };
			}
			tx.phase = "confirmed";
			tx.messageId = j.id;
			if (j.conversationId) tx.conversationId = j.conversationId;
			return { text: `✅ Draft created (not sent) | ID: ${j.id}\nTo send: graph_mail_send_draft id=<full ID above>`, id: j.id };
		});
		txReg("graph_mail_autoreply", "autoreply", "Set automatic replies. args: state=off|always|scheduled, message?, start?, end? (ISO times, for scheduled)", { state: { type: "string" }, message: { type: "string" }, start: { type: "string" }, end: { type: "string" } }, async (a, _exec, tx, send) => {
			const st = String(a.state || "").toLowerCase();
			if (!["off", "always", "scheduled"].includes(st)) throw new Error("state must be off|always|scheduled");
			const payload = { automaticRepliesSetting: { status: st === "off" ? "disabled" : st === "always" ? "alwaysEnabled" : "scheduled", externalAudience: "all" } };
			if (a.message) payload.automaticRepliesSetting.internalReplyMessage = a.message;
			if (st === "scheduled") (payload.automaticRepliesSetting.scheduledStartDateTime = { dateTime: a.start, timeZone: "UTC" }), (payload.automaticRepliesSetting.scheduledEndDateTime = { dateTime: a.end, timeZone: "UTC" });
			const r = await send("/me/mailboxSettings", "PATCH", payload);
			tx.phase = "confirmed";
			tx.httpStatus = r.status;
			return `✅ Automatic replies set: ${st === "off" ? "off" : st} (an error may mean the API is unsupported on personal accounts; verify against actual behavior)`;
		});

		// ── Outbound tools (2xx = submitted, pending read-back) ──
		txReg("graph_mail_send", "send", "Send a message (after submission, read back with graph_mail_sent_check). args: to, subject, body", { to: { type: "string" }, subject: { type: "string" }, body: { type: "string" } }, async (a, _exec, tx, send) => {
			if (!a.to || !a.subject) throw new Error("to and subject are required");
			const content = a.body || "";
			Object.assign(tx, { to: [String(a.to)], subject: String(a.subject), bodySha256: sha256(content) });
			const r = await send("/me/sendMail", "POST", { message: { subject: a.subject, body: { contentType: "Text", content }, toRecipients: [{ emailAddress: { address: a.to } }] } });
			tx.phase = "submitted";
			tx.httpStatus = r.status;
			return submittedText(r.status, tx, `→ ${a.to} | ${a.subject}`);
		});
		// Reply / forward / send draft: pre-read the original message or draft for conversationId, subject and recipients
		// before sending; if the pre-read fails, nothing is sent (not_sent).
		const preRead = (mid, exec) => graph.get(`/me/messages/${enc(mid)}?$select=id,conversationId,subject,from,toRecipients,isDraft`, exec.signal);
		txReg("graph_mail_reply", "reply", `Reply to a message (to the original sender; read back after submission). args: id=${idHint}, body`, { id: { type: "string" }, body: { type: "string" } }, async (a, exec, tx, send) => {
			const mid = await resolveId(a.id, exec, "write");
			tx.messageId = mid;
			const o = await preRead(mid, exec);
			const comment = a.body || "";
			Object.assign(tx, { conversationId: o.conversationId, subject: o.subject, to: addrs(o.from ? [o.from] : []), bodySha256: sha256(comment) });
			const r = await send(`/me/messages/${enc(mid)}/reply`, "POST", { comment });
			tx.phase = "submitted";
			tx.httpStatus = r.status;
			return submittedText(r.status, tx, `reply → ${tx.to.join(",")} | ${o.subject || ""}`);
		});
		txReg("graph_mail_forward", "forward", `Forward a message (read back after submission). args: id=${idHint}, to, body?`, { id: { type: "string" }, to: { type: "string" }, body: { type: "string" } }, async (a, exec, tx, send) => {
			if (!a.to) throw new Error("to is required");
			const mid = await resolveId(a.id, exec, "write");
			tx.messageId = mid;
			const o = await preRead(mid, exec);
			const comment = a.body || "";
			Object.assign(tx, { conversationId: o.conversationId, subject: o.subject, to: [String(a.to)], bodySha256: sha256(comment) });
			const r = await send(`/me/messages/${enc(mid)}/forward`, "POST", { comment, toRecipients: [{ emailAddress: { address: a.to } }] });
			tx.phase = "submitted";
			tx.httpStatus = r.status;
			return submittedText(r.status, tx, `forward → ${a.to} | ${o.subject || ""}`);
		});
		txReg("graph_mail_send_draft", "send_draft", `Send an existing draft (read back after submission). args: id=${cfg.strictIds ? "full draft id (list with graph_mail_drafts first; #numbers and prefixes rejected)" : "#number or id from drafts"}`, { id: { type: "string" } }, async (a, exec, tx, send) => {
			let mid;
			if (cfg.strictIds) mid = await resolveId(a.id, exec, "write");
			else {
				// Legacy behavior: pull the draft list fresh and resolve by number or prefix.
				const dl = await graph.get(`/me/mailFolders/drafts/messages?$top=10&$select=id`, exec.signal);
				const sid = String(a.id || "").replace(/^#/, "").trim();
				mid = /^\d+$/.test(sid) ? listOf(dl)[parseInt(sid, 10) - 1]?.id : sid.length > 60 ? sid : listOf(dl).find((m) => m.id.startsWith(sid))?.id;
				if (!mid) throw new Error("Draft not found — run graph_mail_drafts first");
				const nid = chaseMoved(mid);
				if (nid) {
					const e = new Error(`This message was moved; the new ID is ${nid} (the old ID is invalid; Graph was not called this time — use the new ID)`);
					e.extra = { movedTo: nid };
					throw e;
				}
			}
			tx.messageId = mid;
			const d = await preRead(mid, exec);
			Object.assign(tx, { conversationId: d.conversationId, subject: d.subject, to: addrs(d.toRecipients) });
			if (d.isDraft !== true) throw new Error(`This id is not a draft (isDraft=${d.isDraft}) — it may already be sent or the id is wrong; nothing was sent. Read back with graph_mail_sent_check, or re-list with graph_mail_drafts`);
			const r = await send(`/me/messages/${enc(mid)}/send`, "POST");
			tx.phase = "submitted";
			tx.httpStatus = r.status;
			return submittedText(r.status, tx, `draft → ${tx.to.join(",") || "(no recipients)"} | ${d.subject || ""}`);
		});
		ctx.logger.info("[" + NAME + "] Graph mail tools online (" + 20 + " tools: read/send/manage/drafts/settings + sent read-back · " + (cfg.testTransport ? (T.store ? "test transport · real file layer " + path.basename(T.store.file) : "test transport") : "token source " + (cfg.tokenFile || TOKEN_FILE)) + (T.store ? " · token lock=" + lockState() : "") + " · perSessionCache=" + cfg.perSessionCache + " · strictIds=" + cfg.strictIds + " · markReadOnRead=" + cfg.markReadOnRead + ")");
	},
};
