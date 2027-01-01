import { TokenService } from "./jwt.js";
import { AuthError, validateNip98, type NostrEvent } from "./nostr.js";
import { base64 } from "./base64.js";
import { setting } from "./setting.js";

const PORT = parseInt(setting("PORT") || "8080", 10);
// NodusRetis: where the service listens. HOST: one address or name, or several separated
// by commas. Without HOST: IPv6 and IPv4 on one socket ("::"), or IPv4 only ("0.0.0.0")
// when the system has no IPv6.
const HOSTS_SET = (setting("HOST") || "").split(",").map((s) => s.trim()).filter((s) => s !== "");
const HOSTS = HOSTS_SET.length > 0 ? HOSTS_SET : ["::"];
const ALLOWED_ORIGINS = setting("ALLOWED_ORIGINS")?.split(",").map((s) => s.trim()) || [];

// NodusRetis: the HTTPS proxy. X-Forwarded-For gives the address of the client only when
// the connection comes from an address of this list ("*": any address). Empty: the
// header is not read.
const TRUSTED_PROXY = (setting("TRUSTED_PROXY") || "").split(",").map((s) => s.trim()).filter((s) => s !== "");

// NodusRetis: the largest request body that is read, in bytes. The body of a token
// request is a namespace and two booleans.
const MAX_BODY = parseInt(setting("MAX_BODY_BYTES") || "4096", 10);

/** Token lifetime in seconds (10 minutes) */
const TOKEN_TTL = 600;

/** Rate limit: max requests per window per IP */
const RATE_LIMIT_MAX = 20;
const RATE_LIMIT_WINDOW_MS = 60_000; // 1 minute

/** Namespace format validation */
const NAMESPACE_REGEX = /^nests\/\d+:[0-9a-f]{64}:[a-zA-Z0-9._-]+$/;

const tokenService = new TokenService();

/**
 * Simple in-memory rate limiter per IP.
 */
const rateLimitMap = new Map<string, { count: number; resetAt: number }>();

function checkRateLimit(ip: string): boolean {
  const now = Date.now();
  const entry = rateLimitMap.get(ip);

  if (!entry || now > entry.resetAt) {
    rateLimitMap.set(ip, { count: 1, resetAt: now + RATE_LIMIT_WINDOW_MS });
    return true;
  }

  entry.count++;
  return entry.count <= RATE_LIMIT_MAX;
}

// Clean up expired entries every 5 minutes
setInterval(() => {
  const now = Date.now();
  for (const [ip, entry] of rateLimitMap) {
    if (now > entry.resetAt) rateLimitMap.delete(ip);
  }
}, 5 * 60_000);

/**
 * Replay protection: NIP-98 events are only valid for 60 seconds, but within
 * that window the same signed event could be replayed to mint extra tokens.
 * Track seen event IDs until they age out of the validity window.
 */
const seenEventIds = new Map<string, number>();
const SEEN_EVENT_TTL_MS = 2 * 60_000;

function checkAndRecordEventId(id: string): boolean {
  const now = Date.now();
  if (seenEventIds.has(id)) return false;
  seenEventIds.set(id, now + SEEN_EVENT_TTL_MS);
  return true;
}

setInterval(() => {
  const now = Date.now();
  for (const [id, expiresAt] of seenEventIds) {
    if (now > expiresAt) seenEventIds.delete(id);
  }
}, 60_000);

/**
 * Auth request body from clients.
 */
interface AuthRequest {
  /** MoQ broadcast namespace to access (e.g., "nests/30312:pubkey:roomid") */
  namespace: string;
  /** Whether the client wants publish rights */
  publish?: boolean;
}

/**
 * Structured audit log entry.
 */
function auditLog(event: string, data: Record<string, unknown>) {
  console.log(JSON.stringify({
    timestamp: new Date().toISOString(),
    event,
    ...data,
  }));
}

/**
 * Get CORS origin header. If ALLOWED_ORIGINS is set, validate against it.
 * An empty list falls back to "*" for development convenience, but only
 * outside production — in production it must be configured explicitly.
 */
function getCorsOrigin(requestOrigin: string | null): string {
  if (ALLOWED_ORIGINS.length === 0) {
    return process.env.NODE_ENV === "production" ? "null" : "*";
  }
  if (requestOrigin && ALLOWED_ORIGINS.includes(requestOrigin)) return requestOrigin;
  return ALLOWED_ORIGINS[0];
}

/**
 * Parse the NIP-98 event from the Authorization header.
 * Format: "Nostr <base64-encoded-json-event>"
 */
function parseAuthHeader(header: string): NostrEvent {
  if (!header.startsWith("Nostr ")) {
    throw new AuthError("Authorization header must start with 'Nostr '");
  }

  const encoded = header.slice(6);
  try {
    const decoded = base64.decode(encoded);
    const json = new TextDecoder().decode(decoded);
    return JSON.parse(json) as NostrEvent;
  } catch {
    throw new AuthError("Failed to decode NIP-98 event from Authorization header");
  }
}

/**
 * Handle POST /auth
 *
 * Accepts NIP-98 auth header, returns a JWT for moq-relay.
 */
async function handleAuth(req: Request, clientIp: string): Promise<Response> {
  const origin = req.headers.get("origin");
  const corsOrigin = getCorsOrigin(origin);

  // Rate limit
  if (!checkRateLimit(clientIp)) {
    auditLog("auth_rate_limited", { ip: clientIp });
    return jsonError(429, "Too many requests, try again later", corsOrigin);
  }

  // Parse auth header
  const authHeader = req.headers.get("authorization");
  if (!authHeader) {
    auditLog("auth_failed", { ip: clientIp, reason: "missing_header" });
    return jsonError(401, "Missing Authorization header", corsOrigin);
  }

  let event: NostrEvent;
  try {
    event = parseAuthHeader(authHeader);
  } catch (e) {
    auditLog("auth_failed", { ip: clientIp, reason: "invalid_header" });
    return jsonError(401, (e as Error).message, corsOrigin);
  }

  // Validate NIP-98 event
  let pubkey: string;
  try {
    pubkey = validateNip98(event, req.url, req.method);
  } catch (e) {
    if (e instanceof AuthError) {
      auditLog("auth_failed", { ip: clientIp, pubkey: event.pubkey?.substring(0, 8), reason: e.message });
      return jsonError(401, e.message, corsOrigin);
    }
    return jsonError(500, "Internal error during auth validation", corsOrigin);
  }

  // Reject replayed auth events
  if (!checkAndRecordEventId(event.id)) {
    auditLog("auth_failed", { ip: clientIp, pubkey: pubkey.substring(0, 8), reason: "replayed_event" });
    return jsonError(401, "Auth event already used", corsOrigin);
  }

  // Parse request body
  let body: AuthRequest;
  try {
    body = (await req.json()) as AuthRequest;
  } catch {
    return jsonError(400, "Invalid JSON body", corsOrigin);
  }

  if (!body.namespace || typeof body.namespace !== "string") {
    return jsonError(400, "Missing or invalid 'namespace' field", corsOrigin);
  }

  // Validate namespace format
  if (!NAMESPACE_REGEX.test(body.namespace)) {
    auditLog("auth_failed", { ip: clientIp, pubkey: pubkey.substring(0, 8), reason: "invalid_namespace", namespace: body.namespace });
    return jsonError(400, "Invalid namespace format", corsOrigin);
  }

  // Build JWT claims
  // Subscribe: can read everything under the room namespace
  // Publish: can only write under their own pubkey sub-namespace
  const claims = {
    root: body.namespace,
    get: [""],  // subscribe to everything under root
    ...(body.publish
      ? { put: [pubkey] }  // can only publish under nests/<room>/<their-pubkey>
      : {}),
  };

  const token = await tokenService.signToken(claims, TOKEN_TTL);

  auditLog("auth_success", {
    ip: clientIp,
    pubkey: pubkey.substring(0, 8) + "...",
    namespace: body.namespace,
    publish: !!body.publish,
  });

  return new Response(JSON.stringify({ token }), {
    status: 200,
    headers: {
      "content-type": "application/json",
      "access-control-allow-origin": corsOrigin,
    },
  });
}

/**
 * Handle GET /.well-known/jwks.json
 *
 * Returns the public key set that moq-relay fetches to validate tokens.
 */
function handleJwks(): Response {
  return new Response(JSON.stringify(tokenService.getJwks()), {
    status: 200,
    headers: {
      "content-type": "application/json",
      "cache-control": "public, max-age=60",
    },
  });
}

/**
 * Handle CORS preflight.
 */
function handleOptions(requestOrigin: string | null): Response {
  return new Response(null, {
    status: 204,
    headers: {
      "access-control-allow-origin": getCorsOrigin(requestOrigin),
      "access-control-allow-methods": "GET, POST, OPTIONS",
      "access-control-allow-headers": "Authorization, Content-Type",
      "access-control-max-age": "86400",
    },
  });
}

/**
 * Return a JSON error response.
 */
function jsonError(status: number, message: string, corsOrigin: string = "*"): Response {
  return new Response(JSON.stringify({ error: message }), {
    status,
    headers: {
      "content-type": "application/json",
      "access-control-allow-origin": corsOrigin,
    },
  });
}

/**
 * Main request router.
 */
async function handleRequest(req: Request, clientIp: string): Promise<Response> {
  const url = new URL(req.url);

  if (req.method === "OPTIONS") {
    return handleOptions(req.headers.get("origin"));
  }

  if (url.pathname === "/.well-known/jwks.json" && req.method === "GET") {
    return handleJwks();
  }

  if (url.pathname === "/auth" && req.method === "POST") {
    return handleAuth(req, clientIp);
  }

  // Health check
  if (url.pathname === "/health" && req.method === "GET") {
    return new Response(JSON.stringify({ status: "ok" }), {
      status: 200,
      headers: { "content-type": "application/json" },
    });
  }

  return jsonError(404, "Not found");
}

/**
 * Start the server using Node.js built-in HTTP server.
 */
async function main() {
  await tokenService.init();
  if (ALLOWED_ORIGINS.length === 0) {
    console.warn(
      "WARNING: ALLOWED_ORIGINS is not set. " +
      (process.env.NODE_ENV === "production"
        ? "Cross-origin requests will be rejected."
        : "Allowing all origins (development mode only — set ALLOWED_ORIGINS in production)."),
    );
  }
  auditLog("server_start", { hosts: HOSTS, port: PORT });
  console.log(`moq-auth starting on ${HOSTS.map(hostPort).join(", ")} (paths /auth and /.well-known/jwks.json)`);

  await startNodeServer();
}

/** host:PORT, with an IPv6 address between brackets. */
function hostPort(host: string): string {
  return `${host.includes(":") ? `[${host}]` : host}:${PORT}`;
}

/** The address without the IPv4-mapped IPv6 prefix. */
function plainAddress(a: string): string {
  return a.startsWith("::ffff:") && a.includes(".") ? a.slice(7) : a;
}

/**
 * NodusRetis: the address of the client. The last address of X-Forwarded-For (the one
 * that the proxy adds) when the connection comes from a trusted proxy; else the address
 * of the connection.
 */
function clientAddress(remote: string | undefined, forwarded: string | string[] | undefined): string {
  const peer = plainAddress(remote || "unknown");
  const trusted = TRUSTED_PROXY.includes("*") || TRUSTED_PROXY.map(plainAddress).includes(peer);
  if (!trusted || typeof forwarded !== "string") return peer;
  const last = forwarded.split(",").map((s) => s.trim()).filter((s) => s !== "").pop();
  return last ? plainAddress(last) : peer;
}

async function startNodeServer() {
  const { createServer } = await import("node:http");

  const handler = async (nodeReq: import("node:http").IncomingMessage, nodeRes: import("node:http").ServerResponse) => {
    const clientIp = clientAddress(nodeReq.socket.remoteAddress, nodeReq.headers["x-forwarded-for"]);

    // Build a Request object from the Node.js request
    const protocol = "http";
    const host = nodeReq.headers.host || "localhost";
    const url = `${protocol}://${host}${nodeReq.url}`;

    let body: string | undefined;
    if (nodeReq.method === "POST" || nodeReq.method === "PUT") {
      const read = await new Promise<string | null>((resolve) => {
        const chunks: Buffer[] = [];
        let size = 0;
        nodeReq.on("data", (chunk: Buffer) => {
          size += chunk.length;
          if (size > MAX_BODY) {
            nodeReq.pause();
            resolve(null);
            return;
          }
          chunks.push(chunk);
        });
        nodeReq.on("end", () => resolve(Buffer.concat(chunks).toString()));
        nodeReq.on("error", () => resolve(null));
      });
      if (read === null) {
        auditLog("auth_failed", { ip: clientIp, reason: "body_too_large" });
        nodeRes.writeHead(413, { "content-type": "application/json", connection: "close" });
        nodeRes.end(JSON.stringify({ error: "Request body too large" }), () => nodeReq.destroy());
        return;
      }
      body = read;
    }

    const request = new Request(url, {
      method: nodeReq.method,
      headers: nodeReq.headers as Record<string, string>,
      body: body,
    });

    const response = await handleRequest(request, clientIp);

    nodeRes.writeHead(response.status, Object.fromEntries(response.headers.entries()));
    const responseBody = await response.text();
    nodeRes.end(responseBody);
  };

  // One socket for each address of HOSTS.
  const listen = (host: string) => {
    const server = createServer(handler);
    server.on("error", (err: NodeJS.ErrnoException) => {
      // No IPv6 in this system: IPv4 only, when the operator did not set HOST.
      if (HOSTS_SET.length === 0 && host === "::" && (err.code === "EAFNOSUPPORT" || err.code === "EADDRNOTAVAIL")) {
        console.warn(`moq-auth: no IPv6 here (${err.code}); listening on 0.0.0.0 (IPv4 only)`);
        listen("0.0.0.0");
        return;
      }
      console.error(`moq-auth: cannot listen on ${hostPort(host)}:`, err);
      process.exit(1);
    });
    server.on("listening", () => {
      auditLog("server_listening", { host, port: PORT });
      console.log(`Server listening on http://${hostPort(host)}`);
    });
    // With several addresses, "::" takes IPv6 only, so that "0.0.0.0" can take IPv4.
    server.listen({ port: PORT, host, ipv6Only: HOSTS.length > 1 && host.includes(":") });
  };
  for (const host of HOSTS) listen(host);
}

main().catch((err) => {
  console.error("Failed to start moq-auth:", err);
  process.exit(1);
});
