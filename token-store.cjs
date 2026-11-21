"use strict";
// dsh-graph-mail/token-store.cjs — shared Graph token-file read/write functions.
// Purpose: safe multi-process co-writing of graph-tokens.json (DSH host, side scripts, a login CLI).
// Design:
//   1. Atomic write: same-directory temp file (wx, 0600) -> write fully -> explicit fchmod 600 -> fsync ->
//      rename over the real file -> fsync the directory.
//   2. Cross-process exclusive lock around refresh (lock protocol flock-1): a persistent lock file
//      <tokenfile>.lock in the same directory. Acquire only via
//      open(O_RDWR|O_CREAT|O_NOFOLLOW|O_NONBLOCK|O_EXLOCK, 0600) — the macOS kernel flock; the kernel releases
//      the lock the moment the holder process dies. After acquiring: self-check (reopening with the same flags
//      must yield EAGAIN), path check (fstat vs lstat: same dev/ino), then write holder info
//      {proto, pid, nonce, startedAt, holdUntil, by} through that fd (info is for warnings/text only, never for
//      mutual exclusion). If busy, wait (monotonic deadline, also bound by the caller signal). Userspace never
//      judges staleness, never takes over, never deletes or moves the lock file: a live holder past
//      holdUntil + graceMs only produces a lock-overdue warning; at the deadline the call fails with lock-held.
//      Release only closes our own fd.
//   3. Re-read under lock: if another process already refreshed (more than 2 minutes from expiry), use it.
//   4. Write-back is based on the pre-write re-read; if the token chain (refreshToken, clientId, scope) was
//      replaced by another writer, do not write (CAS).
//   5. On an OAuth error body (invalid_grant etc.) during refresh, re-read first: if the file token is already
//      fresh, use it; if the refresh token changed, retry once with the new one; only then report the error.
//   6. Unparseable read: wait 50ms and 100ms and re-read once each; only then declare not-logged-in (with atomic
//      writes this should not happen; it covers whole-file overwrites by legacy code during mixed operation).
//   7. Login write (writeLogin): take the same lock, then write atomically; if the lock wait exceeds
//      loginLockWaitMs, write anyway (never lose a just-completed login) and return locked:false.
// Switch: a switch file next to the token file (see SWITCH_SUFFIX) is read fresh by the plugin and any external
//   CLI on every call. Present = locking off: getAccessToken, writeLogin and writeToken take the legacy unlocked
//   path (no lock, in-place overwrite, refresh follows the caller signal). Procedure: create/remove the switch
//   file only in a quiet window (no in-flight refresh or login write). Turning locking back on (removing the
//   switch) cannot drain legacy unlocked refreshes already in flight: the legacy path holds no lock, and legacy
//   processes do not honor it, so this module cannot wait for them.
// Refresh round-trip is detached from the caller: after caller cancellation or deadline it still waits for the
//   response (up to refreshTimeoutMs), writes back, then releases the lock; the caller gets its cancellation
//   immediately. A refresh token already rotated by the platform is never lost.
// Logs and errors never carry tokens: events (onEvent) and TokenError text carry only states, counts, pids,
//   timestamps and whitelisted codes (OAuth error codes, AADSTS codes, errno, HTTP status); never token values,
//   token responses or upstream text. Consumers print events only via formatEvent (field whitelist).
// Threat model: concurrent cooperating writers of the same local user; not malicious same-user processes.
// Node core modules only; CJS; ESM consumers use token-store.mjs in the same directory.
const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");
const { performance } = require("node:perf_hooks");

const TOKEN_URL = "https://login.microsoftonline.com/common/oauth2/v2.0/token";
const DEFAULTS = Object.freeze({
	skewMs: 120000, // refresh within 2 minutes of expiry; the under-lock "already fresh" check uses the same line
	parseRetryMs: Object.freeze([50, 100]), // unparseable: wait these delays and re-read once each
	refreshTimeoutMs: 30000, // total cap for one refresh (incl. re-read after OAuth error and at most one retry), detached from the caller; even a refresh that ignores the signal ends at this cap
	holdMs: null, // lock holdUntil = acquire time + holdMs; default refreshTimeoutMs + 5000
	graceMs: 5000, // past holdUntil, grace this long before a lock-overdue warning (warning only, no takeover)
	useCurrentMinMs: 30000, // fast path (getAccessToken only): holder already overdue and the local access token still has this much real lifetime left -> use it (no OAuth call, no write)
	pollMinMs: 10, // lock wait polling: start 10ms, double to 200ms, each jittered x0.5-1.5
	pollMaxMs: 200,
	lockWaitMs: 60000, // lock wait cap (monotonic clock; bounded; also bound by the caller signal)
	loginLockWaitMs: 60000, // writeLogin lock wait cap; at the cap (lock-held) it writes anyway
	sweepStale: false, // on acquire, sweep this module's side files left by dead processes; default off (success and failure paths only clean their own files)
	sweepAgeMs: 600000, // with sweepStale on: sweep only if the owning process is gone or the file is older than 10 minutes
});
// Switch file: "<name>.nolock" next to the token file. Present = locking off (all writers take the legacy
// unlocked path); absent = locking on (default). Read fresh on every token access/write, so changes take effect
// immediately without restart. A file-based switch (not plugin config) keeps the plugin and external processes
// on one shared value.
const SWITCH_SUFFIX = ".nolock";
// Interface version: bump only on incompatible changes to the function surface or the lock protocol; callers
// (CLIs) should check it after loading and stop on mismatch rather than guess. Version 1 ships with flock-1.
const API_VERSION = 1;
// Lock protocol: the proto field of the lock file content. The content format may only gain fields; the meaning
// of proto, pid, nonce, startedAt, holdUntil never changes.
const LOCK_PROTO = "flock-1";
// O_EXLOCK (0x20) from macOS <sys/fcntl.h>: not in node's fs.constants, hard-coded per platform; every acquire
// has a self-check as backstop.
const O_EXLOCK_DARWIN = 0x20;
const C = fs.constants;
const LOCK_FLAGS = C.O_RDWR | C.O_CREAT | C.O_NOFOLLOW | C.O_NONBLOCK | O_EXLOCK_DARWIN;

class TokenError extends Error {
	// code: absent not logged in (file missing) | unparseable (still not a JSON object after re-reads) |
	//   unreadable (permissions etc.) | oauth (token endpoint returned an error body) | refresh (refresh failed
	//   without an error body) | conflict (pre-write re-read unreadable or token chain replaced; controlled
	//   conflict, upper layer re-reads/retries) | lock-held (deadline reached with a live holder; not refreshed) |
	//   lock-io (cannot open the lock file: EACCES, EIO, ELOOP etc.) | lock-unsupported (not macOS, volume without
	//   flock, or self-check failed) | lock-lost (lock not owned on both pre-refresh checks; lock file replaced
	//   outside the protocol) | mode (permissions cannot be fixed or verified) | switch-io (switch file unreadable,
	//   not ENOENT; lock state undecidable)
	constructor(code, message, extra = {}) {
		super(message);
		this.name = "TokenError";
		this.code = code;
		for (const [k, v] of Object.entries(extra)) if (v !== undefined) this[k] = v;
	}
}
// lock-held errors generated by this module's own wait/drain deadlines are registered here; writeLogin's
// "write anyway at the cap" only honors registered ones — a caller-fabricated error of the same code cannot impersonate.
const WAIT_EXPIRED = new WeakSet();

const isObj = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
function parseObj(raw) {
	try {
		const v = JSON.parse(raw);
		return isObj(v) ? v : null;
	} catch {
		return null;
	}
}
// Expiry: expiresAt first; legacy format obtainedAt + expiresIn as fallback.
function expiryOf(t) {
	return t.expiresAt || (t.obtainedAt ? Date.parse(t.obtainedAt) + (t.expiresIn || 3599) * 1000 : 0);
}
// Uncomputable expiry (0, NaN) -> no refresh.
function needsRefresh(t, now = Date.now(), skewMs = DEFAULTS.skewMs) {
	const expAt = expiryOf(t);
	return Boolean(expAt && now > expAt - skewMs);
}
const sameChain = (a, b) => a.refreshToken === b.refreshToken && a.clientId === b.clientId && a.scope === b.scope;
const isOAuthError = (e) => Boolean(e && (e.code === "oauth" || typeof e.oauthError === "string"));

function abortReason(signal) {
	if (signal.reason !== undefined) return signal.reason;
	const e = new Error("This operation was aborted");
	e.name = "AbortError";
	return e;
}
function sleep(ms, signal) {
	return new Promise((resolve, reject) => {
		if (signal && signal.aborted) return reject(abortReason(signal));
		const onAbort = () => {
			clearTimeout(timer);
			reject(abortReason(signal));
		};
		const timer = setTimeout(() => {
			if (signal) signal.removeEventListener("abort", onAbort);
			resolve();
		}, ms);
		if (signal) signal.addEventListener("abort", onAbort, { once: true });
	});
}
// Caller signal cuts first; p keeps running (the caller attaches its own catch to p).
function raceAbort(p, signal) {
	if (!signal) return p;
	if (signal.aborted) return Promise.reject(abortReason(signal));
	return new Promise((resolve, reject) => {
		const onAbort = () => reject(abortReason(signal));
		signal.addEventListener("abort", onAbort, { once: true });
		p.then(
			(v) => {
				signal.removeEventListener("abort", onAbort);
				resolve(v);
			},
			(e) => {
				signal.removeEventListener("abort", onAbort);
				reject(e);
			},
		);
	});
}
// kill(pid, 0): ESRCH = gone; EPERM = alive (another user).
function pidAlive(pid) {
	try {
		process.kill(pid, 0);
		return true;
	} catch (e) {
		return e.code === "EPERM";
	}
}
// System error codes: only uppercase E-codes (EACCES, EIO...); nothing else enters events or text.
const safeErrno = (c) => (typeof c === "string" && /^E[A-Z0-9]{1,20}$/.test(c) ? c : undefined);
const escRe = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

// ── Upstream error whitelist: only OAuth error codes (whitelisted as is, others become "other"), HTTP status
//    (integer 100-599), AADSTS numeric codes (at most 3), system error codes (uppercase E), error class names
//    (a few built-ins). error_description text, custom refresh error text, stacks, causes, other own fields and
//    response bodies never enter error text, error fields or events. ──
const OAUTH_CODES = new Set(["invalid_request", "invalid_client", "invalid_grant", "unauthorized_client", "unsupported_grant_type", "invalid_scope", "access_denied", "interaction_required", "login_required", "consent_required", "server_error", "temporarily_unavailable", "expired_token", "authorization_pending", "slow_down"]);
const safeOAuthCode = (c) => (typeof c === "string" && c ? (OAUTH_CODES.has(c) ? c : "other") : undefined);
const safeStatus = (s) => (Number.isInteger(s) && s >= 100 && s <= 599 ? s : undefined);
const AADSTS_RE = /^AADSTS\d{4,7}$/;
const aadstsOf = (s) => (typeof s === "string" ? [...new Set(s.match(/AADSTS\d{4,7}(?!\d)/g) || [])].slice(0, 3) : []);
const ERROR_NAMES = new Set(["Error", "TypeError", "RangeError", "SyntaxError", "AbortError", "TimeoutError"]);
function oauthFailure(oauthError, { status, aadsts = [] } = {}) {
	const codes = aadsts.filter((x) => typeof x === "string" && AADSTS_RE.test(x)).slice(0, 3);
	return new TokenError("oauth", `token refresh failed: ${oauthError}${codes.length ? " (" + codes.join(", ") + ")" : ""}`, { oauthError, status: safeStatus(status), aadsts: codes.length ? codes : undefined });
}
const REFRESH_TEXT = { "no-token": "token endpoint returned no access_token", "not-json": "token endpoint response is not JSON", network: "cannot reach the token endpoint", timeout: "refresh exceeded the time limit; not refreshed this time", other: "refresh error" };
function refreshFailure(kind, { status, errno, name, limitMs } = {}) {
	const k = REFRESH_TEXT[kind] ? kind : "other";
	const st = safeStatus(status);
	const en = safeErrno(errno);
	const nm = k === "other" && ERROR_NAMES.has(name) ? name : undefined;
	const lim = k === "timeout" && Number.isFinite(limitMs) ? (limitMs % 1000 === 0 ? `limit ${limitMs / 1000}s` : `limit ${limitMs}ms`) : undefined;
	const detail = [st && `HTTP ${st}`, en, nm, lim].filter(Boolean).join(", ");
	return new TokenError("refresh", `token refresh failed: ${REFRESH_TEXT[k]}${detail ? " (" + detail + ")" : ""}`, { kind: k, status: st, errno: en });
}
// Refresh errors are always rebuilt: only whitelisted fields, text composed from fields; the original error
// object itself never leaves.
function safeRefreshError(e) {
	if (e && (e.code === "oauth" || typeof e.oauthError === "string")) return oauthFailure(safeOAuthCode(e.oauthError) || "other", { status: e.status, aadsts: Array.isArray(e.aadsts) ? e.aadsts : [] });
	if (e instanceof TokenError && e.code === "refresh" && REFRESH_TEXT[e.kind]) return refreshFailure(e.kind, { status: e.status, errno: e.errno });
	const errno = safeErrno(e && e.code) || safeErrno(e && e.cause && e.cause.code);
	if (errno) return refreshFailure("network", { errno });
	return refreshFailure("other", { name: e && e.name });
}

// Refresh via the token endpoint: success returns the endpoint JSON (incl. access_token); failure throws
// TokenError: error body = oauth (whitelisted oauthError, status, aadsts), otherwise refresh (kind: no-token,
// not-json, network, other). Text starts with "token refresh failed:" and carries only whitelisted codes.
// If the caller's own signal aborted, signal.reason is returned as is (it comes from the caller, not upstream).
async function refreshViaEndpoint(t, { fetch, signal, tokenUrl = TOKEN_URL } = {}) {
	const f = fetch || globalThis.fetch;
	const body = new URLSearchParams({ client_id: t.clientId, grant_type: "refresh_token", refresh_token: t.refreshToken, scope: t.scope });
	let r;
	try {
		r = await f(tokenUrl, { method: "POST", body, signal });
	} catch (e) {
		if (signal && signal.aborted) throw abortReason(signal);
		throw safeRefreshError(e);
	}
	let j;
	try {
		j = await r.json();
	} catch {
		if (signal && signal.aborted) throw abortReason(signal);
		j = undefined;
	}
	if (isObj(j) && typeof j.access_token === "string" && j.access_token) return j;
	const status = r && r.status;
	if (isObj(j) && typeof j.error === "string" && j.error) throw oauthFailure(safeOAuthCode(j.error), { status, aadsts: aadstsOf(j.error_description) });
	throw refreshFailure(j === undefined ? "not-json" : "no-token", { status });
}

function createTokenStore(opts = {}) {
	const file = opts.file;
	if (typeof file !== "string" || !path.isAbsolute(file)) throw new TypeError("token-store: file must be an absolute path");
	const o = { ...DEFAULTS };
	for (const k of Object.keys(DEFAULTS)) if (opts[k] !== undefined && opts[k] !== null) o[k] = opts[k];
	if (!Array.isArray(o.parseRetryMs)) throw new TypeError("token-store: parseRetryMs must be an array");
	const holdMs = o.holdMs ?? o.refreshTimeoutMs + 5000;
	const F = opts.fs || fs;
	const alive = opts.pidAlive || pidAlive; // only for sweeping dead processes' temp files; the lock side never judges liveness
	// Injection points (tests only): wall clock now, platform, hooks (beforeOpen, afterOpen, afterAcquire, onBusy, beforeRelease, afterRelease)
	const now = typeof opts.now === "function" ? opts.now : Date.now;
	const platform = opts.platform ?? process.platform;
	const mono = () => performance.now(); // lock wait deadlines use the monotonic clock only
	const hooks = opts.hooks || {};
	const emit = (type, extra = {}) => {
		if (!opts.onEvent) return;
		try {
			opts.onEvent({ type, at: Date.now(), pid: process.pid, ...extra });
		} catch {}
	};
	const dir = path.dirname(file);
	const base = path.basename(file);
	const lockPath = file + ".lock";
	const nonce = () => crypto.randomBytes(8).toString("hex");
	// This module's only side files are atomic-write temps .<base>.<pid>.<nonce>.tmp (flock-1 produces no .lock.*.tmp or .reap).
	const SIDE = new RegExp(`^\\.${escRe(base)}\\.(\\d+)\\.[0-9a-f]{16}\\.tmp$`);

	// ── Read: missing = absent (no retry); unparseable/unreadable: re-read after parseRetryMs delays, then
	//    return unparseable / unreadable ──
	async function read({ signal } = {}) {
		for (let i = 0; ; i++) {
			let raw;
			let err = null;
			try {
				raw = F.readFileSync(file, "utf8");
			} catch (e) {
				if (e.code === "ENOENT") return { state: "absent", retries: i };
				err = e;
			}
			const token = err ? null : parseObj(raw);
			if (token) return { state: "ok", token, retries: i };
			const state = err ? "unreadable" : "unparseable";
			if (i >= o.parseRetryMs.length) {
				emit("read-fail", { state, code: err ? safeErrno(err.code) : undefined, retries: i });
				return { state, code: err ? safeErrno(err.code) : undefined, retries: i };
			}
			emit("read-retry", { attempt: i + 1, state });
			await sleep(o.parseRetryMs[i], signal);
		}
	}
	function notLoggedIn(r) {
		if (r.state === "absent") return new TokenError("absent", `Not logged in: token file does not exist (${base})`);
		if (r.state === "unreadable") return new TokenError("unreadable", `Not logged in: token file unreadable (${safeErrno(r.code) || "unknown error"}, re-read ${r.retries} time(s))`);
		return new TokenError("unparseable", `Not logged in: token file unparseable (still not a complete JSON object after ${r.retries} re-read(s))`);
	}

	// ── Atomic write: readers see either the whole old file or the whole new file; permissions explicitly 600 ──
	// Low-level dangerous entry: writeAtomic only writes atomically — no lock, no pre-write re-read, no CAS, no
	// switch check; it must not impersonate a login write (writeLogin) or a refresh write (getAccessToken).
	function writeAtomic(obj) {
		const data = JSON.stringify(obj, null, 2);
		const tmp = path.join(dir, `.${base}.${process.pid}.${nonce()}.tmp`);
		let fd;
		try {
			fd = F.openSync(tmp, "wx", 0o600);
			F.writeFileSync(fd, data);
			F.fchmodSync(fd, 0o600); // explicit 600: not relying on umask or the old file's permissions
			F.fsyncSync(fd);
			F.closeSync(fd);
			fd = undefined;
			F.renameSync(tmp, file);
		} catch (e) {
			if (fd !== undefined)
				try {
					F.closeSync(fd);
				} catch {}
			try {
				F.unlinkSync(tmp);
			} catch {}
			throw e;
		}
		// Directory fsync (persist the rename): failure does not roll back the renamed file, but is not silent —
		// emit dir-fsync-fail.
		try {
			const d = F.openSync(dir, "r");
			try {
				F.fsyncSync(d);
			} finally {
				F.closeSync(d);
			}
		} catch (e) {
			emit("dir-fsync-fail", { code: safeErrno(e && e.code) });
		}
		// Verify permissions after rename: not 600 -> fix and emit an event; cannot fix -> error.
		// lstat treats only ENOENT (file moved away by another writer) as "ignore"; EACCES etc. report as mode.
		const modeNow = () => {
			try {
				return F.lstatSync(file).mode & 0o777;
			} catch (e) {
				if (e && e.code === "ENOENT") return null; // moved away by another writer: ignore
				const errno = safeErrno(e && e.code);
				throw new TokenError("mode", `Cannot read token file permissions after rename (${errno || "unknown error"})`, { errno });
			}
		};
		const m0 = modeNow();
		if (m0 !== null && m0 !== 0o600) {
			try {
				F.chmodSync(file, 0o600);
			} catch {}
			const m1 = modeNow();
			emit("mode-fixed", { from: m0.toString(8), to: m1 === null ? null : m1.toString(8) });
			if (m1 !== null && m1 !== 0o600) throw new TokenError("mode", `Token file permissions are still ${m1.toString(8)} after fix-up, not 600`);
		}
		emit("write", { bytes: Buffer.byteLength(data) });
	}
	// ── Legacy unlocked path (used when the switch file is present): read/write/refresh as in v0.3.0 —
	//    refresh follows the caller signal, in-place whole-file overwrite, no lock, no re-read; same error texts
	//    (the not-logged-in text is up to the caller) ──
	function legacyRead() {
		try {
			return JSON.parse(F.readFileSync(file, "utf8"));
		} catch {
			return null;
		}
	}
	function legacyWrite(t) {
		F.writeFileSync(file, JSON.stringify(t, null, 2), { mode: 0o600 });
	}
	async function legacyGetAccessToken({ signal, refresh }) {
		const t = legacyRead();
		if (!t) throw new TokenError("absent", `Not logged in: token file does not exist or is unreadable (${base})`);
		const expAt = expiryOf(t);
		if (expAt && Date.now() > expAt - 120000) {
			let j;
			try {
				j = await refresh(t, signal);
			} catch (e) {
				if (signal && signal.aborted) throw abortReason(signal); // caller cancellation returned as is
				throw safeRefreshError(e); // upstream errors on the legacy path are rebuilt too, never passed through
			}
			if (!j || typeof j.access_token !== "string" || !j.access_token) throw refreshFailure("no-token");
			const nt = { ...t, accessToken: j.access_token, refreshToken: j.refresh_token ?? t.refreshToken, expiresAt: Date.now() + (j.expires_in ?? 3600) * 1000 };
			legacyWrite(nt);
			return j.access_token;
		}
		return t.accessToken;
	}
	const switchPath = file + SWITCH_SUFFIX;
	// Switch read fresh: only ENOENT means "absent = locking on"; unreadable errors (EACCES etc.) are not guessed —
	// throw switch-io (no refresh, no write).
	function isLockOn() {
		try {
			F.lstatSync(switchPath);
			return false;
		} catch (e) {
			if (e && e.code === "ENOENT") return true;
			const errno = safeErrno(e && e.code);
			emit("switch-io", { code: errno });
			throw switchError(errno);
		}
	}

	// ── Lock (flock-1): mutual exclusion is the kernel's job. The lock lives while the holder lives (suspended or
	//    stuck event loop still counts as alive); the kernel releases it the moment the holder dies (SIGKILL too).
	//    The lock file is persistent: never deleted, never replaced within the protocol; holder info is rewritten
	//    only through the holding fd and is for warnings/text only — unreadable info affects text, not exclusion ──
	const closeQuiet = (fd) => {
		try {
			F.closeSync(fd);
		} catch {}
	};
	const busy = (e) => e && (e.code === "EAGAIN" || e.code === "EWOULDBLOCK");
	function lockError(e) {
		const code = safeErrno(e && e.code);
		if (code === "ENOTSUP" || code === "EOPNOTSUPP") {
			emit("lock-unsupported", { why: "errno", code });
			return new TokenError("lock-unsupported", `Token lock unavailable: this volume does not support flock (${code}); not refreshed, not written`, { errno: code });
		}
		emit("lock-io", { code });
		return new TokenError("lock-io", `Cannot open the token lock file (${code || "unknown error"}); not refreshed, not written`, { errno: code });
	}
	// One try: acquired -> fd; live holder (EAGAIN) -> null; other errors throw lock-io / lock-unsupported.
	function openLock() {
		try {
			return F.openSync(lockPath, LOCK_FLAGS, 0o600);
		} catch (e) {
			if (busy(e)) return null;
			throw lockError(e);
		}
	}
	// Lock file mode 600: O_CREAT's 0600 is masked by umask (e.g. umask 0277 creates 400 and the next O_RDWR open
	// gets EACCES); fix through the opened fd. A failed fix is not reported separately: the self-check reopen gets
	// EACCES and throws lock-io.
	function fixMode(fd) {
		let m;
		try {
			m = F.fstatSync(fd).mode & 0o777;
		} catch {
			return;
		}
		if (m === 0o600) return;
		try {
			F.fchmodSync(fd, 0o600);
		} catch {}
	}
	// Self-check: reopen with the same flags — must get EAGAIN; if it also acquires, the lock is not effective
	// (filesystem without flock etc.): close the second fd and throw lock-unsupported. (The first fd is not closed
	// here: acquire's unified cleanup closes it, so both fds still get closed; avoids double-closing a reused fd number.)
	function selfCheck(fd) {
		let fd2;
		try {
			fd2 = F.openSync(lockPath, LOCK_FLAGS, 0o600);
		} catch (e) {
			if (busy(e)) return;
			throw lockError(e);
		}
		closeQuiet(fd2);
		emit("lock-unsupported", { why: "self-check" });
		throw new TokenError("lock-unsupported", "Token lock is not effective: reopening with the same flags also succeeded (filesystem does not support flock?); not refreshed, not written");
	}
	// Path check: fstat(fd) vs lstat(lockPath) — same dev, same ino, regular file. Lock file gone -> false;
	// other lstat errors throw lock-io.
	function samePath(fd) {
		let b;
		try {
			b = F.lstatSync(lockPath);
		} catch (e) {
			if (e.code === "ENOENT") return false;
			throw lockError(e);
		}
		const a = F.fstatSync(fd);
		return b.isFile() && a.dev === b.dev && a.ino === b.ino;
	}
	// Read holder info (warnings/text only): unreadable or not flock-1 format -> null (holder unknown).
	function readHolder() {
		let fd;
		try {
			fd = F.openSync(lockPath, C.O_RDONLY | C.O_NOFOLLOW | C.O_NONBLOCK);
			const buf = Buffer.alloc(1024);
			const n = F.readSync(fd, buf, 0, buf.length, 0);
			const v = parseObj(buf.subarray(0, n).toString("utf8"));
			return v && v.proto === LOCK_PROTO && Number.isInteger(v.pid) && v.pid > 0 && typeof v.nonce === "string" && Number.isFinite(v.startedAt) && Number.isFinite(v.holdUntil) ? { pid: v.pid, startedAt: v.startedAt, holdUntil: v.holdUntil } : null;
		} catch {
			return null;
		} finally {
			if (fd !== undefined) closeQuiet(fd);
		}
	}
	// Write holder info through the holding fd (truncate then write); failure does not affect the acquired lock,
	// only emits an event.
	function writeInfo(fd, me) {
		try {
			const data = Buffer.from(JSON.stringify(me));
			F.ftruncateSync(fd, 0);
			F.writeSync(fd, data, 0, data.length, 0);
		} catch (e) {
			emit("lock-info-fail", { code: safeErrno(e && e.code) });
		}
	}
	const heldMsOf = (h) => (h ? Math.max(0, Math.round(now() - h.startedAt)) : undefined);
	function heldError(holder) {
		const who = holder ? `pid ${holder.pid}, held for ${(heldMsOf(holder) / 1000).toFixed(1)}s` : "holder unknown";
		const e = new TokenError("lock-held", `Token lock is held by a live holder: ${who}; not refreshed this time`, { holderPid: holder ? holder.pid : undefined, heldMs: heldMsOf(holder) });
		WAIT_EXPIRED.add(e); // only this module's own wait/drain deadline errors are registered; a caller cannot impersonate with TokenError("lock-held") as an abort reason
		return e;
	}
	function sweep() {
		let names;
		try {
			names = F.readdirSync(dir);
		} catch {
			return;
		}
		for (const n of names) {
			const m = SIDE.exec(n);
			if (!m) continue;
			const pid = Number(m[1]);
			const p = path.join(dir, n);
			let st;
			try {
				st = F.lstatSync(p);
			} catch {
				continue;
			}
			if (Date.now() - st.mtimeMs > o.sweepAgeMs || (pid !== process.pid && !alive(pid))) {
				try {
					F.unlinkSync(p);
					emit("sweep", { name: n });
				} catch {}
			}
		}
	}
	// Lock handle: owned() = fd not closed and fstat vs lstat(lock file) same dev/ino (always true for cooperating
	// writers, which never delete or replace the lock file); release() = close our own fd only, idempotent;
	// never deletes or truncates the lock file.
	function handle(fd, me) {
		let closed = false;
		return {
			info: me,
			owned() {
				if (closed) return false;
				try {
					const a = F.fstatSync(fd);
					const b = F.lstatSync(lockPath);
					return b.isFile() && a.dev === b.dev && a.ino === b.ino;
				} catch {
					return false;
				}
			},
			release() {
				if (closed) return;
				closed = true;
				if (hooks.beforeRelease) hooks.beforeRelease(me);
				closeQuiet(fd);
				if (hooks.afterRelease) hooks.afterRelease(me);
			},
		};
	}
	// Acquire: platform gate -> try open (O_EXLOCK|O_NONBLOCK) -> fix mode 600 -> self-check -> path check ->
	// write info. On EAGAIN, wait: each round reads holder info for warnings only; wall clock past
	// holdUntil + graceMs emits lock-overdue once (no takeover); onOverdue is getAccessToken's fast path
	// (a non-undefined return is used directly, without acquiring). Deadlines use the monotonic clock only:
	// at the cap throw lock-held; on caller abort emit lock-held first then throw signal.reason; jittered sleeps
	// never exceed the remaining time.
	async function acquire({ signal, waitMs = o.lockWaitMs, deadline, onOverdue } = {}) {
		if (platform !== "darwin") {
			emit("lock-unsupported", { why: "platform" });
			throw new TokenError("lock-unsupported", `Token locking only works on macOS (this platform is not darwin); not refreshed, not written. To use the legacy unlocked path, explicitly create the switch file ${base}${SWITCH_SUFFIX}`);
		}
		const t0 = mono();
		const end = deadline ?? t0 + waitMs;
		let delay = o.pollMinMs;
		let holder = null;
		let seenBusy = false;
		let overdueNoted = false;
		const heldEvent = (by) => emit("lock-held", { holderPid: holder ? holder.pid : undefined, heldMs: heldMsOf(holder), waitedMs: Math.round(mono() - t0), by, refreshed: false });
		for (;;) {
			if (signal && signal.aborted) {
				if (seenBusy) heldEvent("signal");
				throw abortReason(signal);
			}
			if (hooks.beforeOpen) await hooks.beforeOpen();
			const fd = openLock();
			if (fd !== null) {
				// Between a successful open and handing out the handle: mode fix, self-check, hooks, path check,
				// info write — any throw closes the fd here (the kernel lock releases with it), never left to
				// process exit; closed exactly once.
				let handed = false;
				try {
					fixMode(fd);
					selfCheck(fd);
					if (hooks.afterOpen) await hooks.afterOpen();
					if (samePath(fd)) {
						if (hooks.afterAcquire) await hooks.afterAcquire();
						// Final cancellation check before handing out the handle: if the caller aborted during the
						// post-open awaits (afterOpen, afterAcquire), do not hand out, do not write info, do not emit
						// lock-acquired; return signal.reason as is. The fd is not handed out; the finally below closes it.
						if (signal && signal.aborted) throw abortReason(signal);
						const startedAt = now();
						const me = { proto: LOCK_PROTO, pid: process.pid, nonce: nonce(), startedAt, holdUntil: startedAt + holdMs, by: "dsh-graph-mail/token-store" };
						writeInfo(fd, me);
						emit("lock-acquired", { waitedMs: Math.round(mono() - t0) });
						if (o.sweepStale) sweep();
						const h = handle(fd, me);
						handed = true;
						return h;
					}
				} finally {
					if (!handed) closeQuiet(fd); // any fd not handed out is closed here (incl. the lock file replaced between open and check)
				}
				emit("lock-path-changed"); // lock file replaced between open and check (only out-of-protocol intervention does this): back to the wait loop
			} else {
				seenBusy = true;
				holder = readHolder();
				if (hooks.onBusy) hooks.onBusy(holder);
				if (holder && !overdueNoted && now() > holder.holdUntil + o.graceMs) {
					overdueNoted = true;
					emit("lock-overdue", { holderPid: holder.pid, heldMs: heldMsOf(holder) });
				}
				if (overdueNoted && onOverdue) {
					const v = await onOverdue(holder);
					if (v !== undefined) return { fast: v };
				}
			}
			const left = end - mono();
			if (left <= 0) {
				heldEvent("wait");
				throw heldError(holder);
			}
			try {
				await sleep(Math.max(1, Math.min(delay * (0.5 + Math.random()), left)), signal);
			} catch (e) {
				if (signal && signal.aborted) heldEvent("signal");
				throw e;
			}
			delay = Math.min(delay * 2, o.pollMaxMs);
		}
	}
	// Low-level dangerous entry: withLock only provides the lock — no refresh CAS, no login-write impersonation;
	// fn must do its own CAS when writing the token file.
	async function withLock(fn, { signal, waitMs } = {}) {
		const h = await acquire({ signal, waitMs });
		try {
			return await fn(h);
		} finally {
			h.release();
		}
	}
	// Drain in-flight refreshes before taking the unlocked path: when the switch file was just created, a process
	// on the locked path may still be refreshing and holding the kernel lock. The unlocked path waits for its
	// release first (gate only: opens and immediately closes, never creates or holds the lock). No lock file =
	// nobody ever locked, no wait; non-darwin = no wait (legacy path stays usable); at the wait cap throw lock-held
	// (by drain). Other open errors (EACCES, EIO, ELOOP, EOPNOTSUPP etc.) cannot prove the drain completed: throw
	// lock-io / lock-unsupported like openLock (same events), never enter the legacy path, never write.
	// Already cancelled = no drain: check the signal at entry and before each try-open; on abort throw
	// signal.reason as is (touch no lock file, enter no legacy path). Non-darwin skips the drain but still checks
	// at entry; on darwin the entry check is the one before the first try-open.
	async function drainLocked({ signal, waitMs = o.lockWaitMs } = {}) {
		if (platform !== "darwin") {
			if (signal && signal.aborted) throw abortReason(signal);
			return;
		}
		const t0 = mono();
		let waited = false;
		for (let delay = o.pollMinMs; ; delay = Math.min(delay * 2, o.pollMaxMs)) {
			if (signal && signal.aborted) throw abortReason(signal);
			let fd;
			try {
				fd = F.openSync(lockPath, C.O_RDWR | C.O_NOFOLLOW | C.O_NONBLOCK | O_EXLOCK_DARWIN);
			} catch (e) {
				if (e && e.code === "ENOENT") return;
				if (!busy(e)) throw lockError(e);
			}
			if (fd !== undefined) {
				closeQuiet(fd);
				if (waited) emit("lock-drain-wait", { waitedMs: Math.round(mono() - t0) });
				return;
			}
			waited = true;
			const left = t0 + waitMs - mono();
			if (left <= 0) {
				const holder = readHolder();
				emit("lock-held", { holderPid: holder ? holder.pid : undefined, heldMs: heldMsOf(holder), waitedMs: Math.round(mono() - t0), by: "drain", refreshed: false });
				throw heldError(holder);
			}
			await sleep(Math.max(1, Math.min(delay * (0.5 + Math.random()), left)), signal);
		}
	}

	// ── Refresh (under lock): detached from the caller with its own deadline; write-back based on the pre-write
	//    re-read; if the token chain changed, do not write ──
	async function commitRefresh(h, base0, refresh) {
		const sig = AbortSignal.timeout(o.refreshTimeoutMs);
		// One refresh round: even if refresh ignores sig, it ends at refreshTimeoutMs (the total cap is hard;
		// late results are neither written nor used — if the platform already rotated the refresh token, that new
		// token is lost); errors are always rebuilt, whitelisted fields only.
		const callRefresh = async (t) => {
			const p = Promise.resolve().then(() => refresh(t, sig));
			p.catch(() => {});
			try {
				return await raceAbort(p, sig);
			} catch (e) {
				if (sig.aborted) {
					emit("refresh-timeout", { limitMs: o.refreshTimeoutMs });
					throw refreshFailure("timeout", { limitMs: o.refreshTimeoutMs });
				}
				throw safeRefreshError(e);
			}
		};
		// Under-lock re-reads share the same deadline: if sig fires during a re-read backoff sleep, normalize to
		// the refreshFailure timeout kind; never leak the raw TimeoutError.
		const readIn = async () => {
			try {
				return await read({ signal: sig });
			} catch (e) {
				if (sig.aborted) {
					emit("refresh-timeout", { limitMs: o.refreshTimeoutMs });
					throw refreshFailure("timeout", { limitMs: o.refreshTimeoutMs });
				}
				throw e;
			}
		};
		try {
			emit("refresh-start");
			let used = base0;
			let res;
			try {
				res = await callRefresh(used);
			} catch (e) {
				if (!isOAuthError(e)) throw e;
				const again = await readIn();
				if (again.state === "ok" && !needsRefresh(again.token, now(), o.skewMs)) {
					emit("refresh-recovered", { why: e.oauthError });
					return again.token.accessToken;
				}
				if (again.state !== "ok" || !again.token.refreshToken || again.token.refreshToken === used.refreshToken) throw e;
				emit("refresh-retry", { why: e.oauthError });
				used = again.token;
				res = await callRefresh(used);
			}
			if (!res || typeof res.access_token !== "string" || !res.access_token) throw refreshFailure("no-token");
			const cur = await readIn();
			// Pre-write re-read unreadable (cannot read / cannot parse) = cannot judge whether the token chain
			// changed: fail closed — do not write, keep the original file, throw a controlled conflict.
			if (cur.state === "unreadable" || cur.state === "unparseable") {
				emit("cas-conflict", { state: cur.state });
				throw new TokenError("conflict", `Token file pre-write re-read ${cur.state === "unreadable" ? "unreadable" : "unparseable"}: cannot judge whether the token chain was replaced; this refresh result is not written back and not used (original kept) — re-read and retry`, { state: cur.state });
			}
			// Token file gone, or the chain replaced by another writer: do not write; use the new file's access
			// token only if it is readable and fresh, otherwise throw a controlled conflict for the upper layer to
			// re-read/retry — an access_token obtained with the old chain is never handed out.
			if (cur.state === "absent" || (cur.state === "ok" && !sameChain(cur.token, used))) {
				const state = cur.state === "absent" ? "absent" : "changed";
				emit("cas-conflict", { state });
				if (cur.state === "ok" && !needsRefresh(cur.token, now(), o.skewMs)) return cur.token.accessToken;
				throw new TokenError("conflict", state === "absent" ? "Token file disappeared during refresh: this refresh result is not written back and not used — re-read and retry" : "Token chain was replaced by another writer during refresh and the new file is also near expiry: the old-chain token is not used — re-read and retry", { state });
			}
			const baseW = cur.token; // here cur is ok and same-chain (unreadable/absent/changed all branched above)
			const nt = { ...baseW, accessToken: res.access_token, refreshToken: res.refresh_token ?? used.refreshToken, expiresAt: now() + (res.expires_in ?? 3600) * 1000 };
			// Not owned before write-back: cooperating writers never reach this (the lock file is persistent);
			// only out-of-protocol intervention remains. Warn, then write per CAS anyway (the new refresh token must not be lost).
			if (!h.owned()) emit("lock-lost", { at: "before-write" });
			writeAtomic(nt);
			emit("refresh-ok");
			return nt.accessToken;
		} finally {
			h.release();
		}
	}

	// ── Get access token: read outside the lock; not near expiry -> use directly (no lock); near expiry ->
	//    acquire, re-read, refresh ──
	// refresh(t, signal): success returns the endpoint JSON (access_token, refresh_token?, expires_in?); failure
	// throws (OAuth errors carry code "oauth" or oauthError).
	// Fast path: while waiting, if the holder is already overdue, re-read the token file; if the access token still
	// has useCurrentMinMs or more of real lifetime, return it directly (no OAuth call, no write) and emit
	// lock-overdue-use-current. Not overdue = no fast path.
	async function getAccessToken({ signal, refresh } = {}) {
		if (typeof refresh !== "function") throw new TypeError("token-store: getAccessToken requires refresh(t, signal)");
		if (!isLockOn()) {
			emit("lock-off");
			await drainLocked({ signal });
			return legacyGetAccessToken({ signal, refresh });
		}
		const r0 = await read({ signal });
		if (r0.state !== "ok") throw notLoggedIn(r0);
		if (!needsRefresh(r0.token, now(), o.skewMs)) return r0.token.accessToken;
		const onOverdue = async (holder) => {
			const r = await read({ signal });
			if (r.state !== "ok" || typeof r.token.accessToken !== "string" || !r.token.accessToken) return undefined;
			const remain = expiryOf(r.token) - now();
			if (!(remain >= o.useCurrentMinMs)) return undefined;
			emit("lock-overdue-use-current", { holderPid: holder ? holder.pid : undefined, heldMs: holder ? Math.max(0, Math.round(now() - holder.startedAt)) : undefined, remainS: Math.floor(remain / 1000) });
			return r.token.accessToken;
		};
		const deadline = performance.now() + o.lockWaitMs; // both acquire rounds share one monotonic deadline
		for (let round = 0; ; round++) {
			const h = await acquire({ signal, deadline, onOverdue });
			if (h.fast !== undefined) return h.fast;
			// Switch file created while waiting: re-check the switch after acquiring; already off -> release and
			// take the legacy unlocked path (all writers on the same generation).
			let on;
			try {
				on = isLockOn();
			} catch (e) {
				h.release();
				throw e;
			}
			if (!on) {
				h.release();
				emit("lock-off", { late: true });
				return legacyGetAccessToken({ signal, refresh });
			}
			let flight = null;
			try {
				const r1 = await read({ signal });
				if (r1.state !== "ok") throw notLoggedIn(r1);
				if (!needsRefresh(r1.token, now(), o.skewMs)) {
					emit("refresh-skip");
					return r1.token.accessToken;
				}
				if (!h.owned()) {
					emit("lock-lost", { at: "before-refresh", round });
					if (round < 1) continue;
					throw new TokenError("lock-lost", "Token lock was not owned on both pre-refresh checks (lock file replaced outside the protocol); not refreshed this time");
				}
				flight = commitRefresh(h, r1.token, refresh);
			} finally {
				if (!flight) h.release();
			}
			flight.catch(() => {}); // no unhandled rejection if the caller already left
			return raceAbort(flight, signal);
		}
	}

	// ── Login write: a whole new file; take the same lock then write atomically; if the wait cap is reached with a
	//    live holder (lock-held), write anyway — never lose a just-completed login; lock-io / lock-unsupported still
	//    throw, no write. "Write anyway at the cap" only honors lock-held errors generated by this module's own
	//    waits: drain open errors do not count; caller abort always returns signal.reason as is, no write (even if
	//    the reason itself is a TokenError("lock-held")). The non-throwing branches count too: after a normal drain
	//    return or a normal acquire return, check once more right before each write point (locked writeAtomic,
	//    unlocked legacyWrite) ──
	const mayWriteUnlocked = (e, signal) => !(signal && signal.aborted) && WAIT_EXPIRED.has(e);
	async function writeLogin(token, { signal, waitMs = o.loginLockWaitMs } = {}) {
		if (!isObj(token) || !token.accessToken || !token.refreshToken) throw new TypeError("token-store: writeLogin requires an object with accessToken and refreshToken");
		if (!isLockOn()) {
			try {
				await drainLocked({ signal, waitMs });
			} catch (e) {
				if (signal && signal.aborted) throw abortReason(signal); // unlocked path: cancellation never lands
				if (!mayWriteUnlocked(e, signal)) throw e;
				emit("login-unlocked", { waitMs });
			}
			if (signal && signal.aborted) throw abortReason(signal); // final pre-write cancellation check: abort after a normal drain return still never lands
			legacyWrite(token);
			return { locked: false, lockOff: true };
		}
		let h = null;
		try {
			h = await acquire({ signal, waitMs });
		} catch (e) {
			if (signal && signal.aborted) throw abortReason(signal); // locked path: cancellation never lands
			if (!mayWriteUnlocked(e, signal)) throw e;
			emit("login-unlocked", { waitMs });
		}
		try {
			if (signal && signal.aborted) throw abortReason(signal); // final pre-write cancellation check: abort after a normal acquire return still never lands; inside this try, a held lock is still released by finally
			writeAtomic(token);
			return { locked: Boolean(h) };
		} finally {
			if (h) h.release();
		}
	}

	// Whole-file write honoring the switch: locking on = atomic write; off = legacy in-place whole-file overwrite.
	// Low-level dangerous entry: writeToken takes no lock, does no CAS, does not drain in-flight refreshes; only
	// for legacy call sites that need a switch-honoring whole-file overwrite (the plugin does not use it);
	// login writes use writeLogin, refresh uses getAccessToken.
	function writeToken(obj) {
		if (isLockOn()) writeAtomic(obj);
		else legacyWrite(obj);
	}

	// Public surface: read, getAccessToken, writeLogin are the proper paths; writeAtomic, writeToken, withLock are
	// low-level dangerous entries (see their comments).
	return { file, lockPath, switchPath, lockEnabled: isLockOn, read, writeAtomic, writeToken, writeLogin, withLock, getAccessToken, sweep };
}
// ── Event field whitelist: consumers print token-layer events only via formatEvent. Each event type emits only
//    the fields listed here; values must be finite numbers, booleans, or that field's enum / system error code /
//    whitelisted OAuth code; other fields (incl. tokens and text) and non-conforming values never appear ──
const V = {
	int: (v) => Number.isInteger(v),
	num: (v) => typeof v === "number" && Number.isFinite(v),
	bool: (v) => typeof v === "boolean",
	errno: (v) => safeErrno(v) !== undefined,
	oauth: (v) => v === "other" || OAUTH_CODES.has(v),
	mode: (v) => typeof v === "string" && /^[0-7]{3}$/.test(v),
	of: (...xs) => (v) => xs.includes(v),
};
const EVENT_CHECKS = {
	"read-retry": { attempt: V.int, state: V.of("unreadable", "unparseable") },
	"read-fail": { state: V.of("unreadable", "unparseable"), code: V.errno, retries: V.int },
	"mode-fixed": { from: V.mode, to: V.mode },
	write: { bytes: V.int },
	"dir-fsync-fail": { code: V.errno },
	"lock-off": { late: V.bool },
	"switch-io": { code: V.errno },
	"lock-unsupported": { why: V.of("platform", "self-check", "errno"), code: V.errno },
	"lock-io": { code: V.errno },
	"lock-info-fail": { code: V.errno },
	"lock-acquired": { waitedMs: V.num },
	"lock-path-changed": {},
	"lock-overdue": { holderPid: V.int, heldMs: V.num },
	"lock-overdue-use-current": { holderPid: V.int, heldMs: V.num, remainS: V.num },
	"lock-held": { holderPid: V.int, heldMs: V.num, waitedMs: V.num, by: V.of("wait", "signal", "drain"), refreshed: V.bool },
	"lock-lost": { at: V.of("before-refresh", "before-write"), round: V.int },
	"lock-drain-wait": { waitedMs: V.num },
	sweep: {},
	"refresh-start": {},
	"refresh-skip": {},
	"refresh-recovered": { why: V.oauth },
	"refresh-retry": { why: V.oauth },
	"refresh-timeout": { limitMs: V.num },
	"refresh-ok": {},
	"cas-conflict": { state: V.of("unreadable", "unparseable", "absent", "changed") },
	"login-unlocked": { waitMs: V.num },
};
const EVENT_FIELDS = Object.freeze(Object.fromEntries(Object.entries(EVENT_CHECKS).map(([t, c]) => [t, Object.freeze(Object.keys(c))])));
// One line: "type field=value ..."; unknown types or non-objects return unknown-event.
function formatEvent(e) {
	if (!isObj(e) || typeof e.type !== "string" || !Object.prototype.hasOwnProperty.call(EVENT_CHECKS, e.type)) return "unknown-event";
	const parts = [];
	for (const [k, ok] of Object.entries(EVENT_CHECKS[e.type])) if (e[k] !== undefined && ok(e[k])) parts.push(`${k}=${e[k]}`);
	return parts.length ? `${e.type} ${parts.join(" ")}` : e.type;
}

// Read the switch without creating an instance (status checks, CLI printing).
// Only ENOENT means locking on; other unreadable errors throw switch-io.
function lockEnabled(file) {
	try {
		fs.lstatSync(file + SWITCH_SUFFIX);
		return false;
	} catch (e) {
		if (e && e.code === "ENOENT") return true;
		throw switchError(safeErrno(e && e.code));
	}
}
function switchError(errno) {
	return new TokenError("switch-io", `Switch file unreadable (${errno || "unknown error"}): cannot determine lock state; not refreshed, not written`, { errno });
}

module.exports = { API_VERSION, createTokenStore, refreshViaEndpoint, lockEnabled, TokenError, expiryOf, needsRefresh, TOKEN_URL, SWITCH_SUFFIX, DEFAULTS, EVENT_FIELDS, formatEvent };
