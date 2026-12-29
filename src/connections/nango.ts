import * as Effect from "effect/Effect";
import * as Schema from "effect/Schema";
import { createNangoCustodyHttp } from "../nango-custody-http.js";
import { VeilError } from "../index.js";
import {
  ConnectionsError,
  type CustodyAdapter,
  type HeldKeys,
} from "./contract.js";

/**
 * Trusted host configuration. `staticIntegrationId` is an API-key integration
 * whose proxy attaches the credential an owner pasted.
 */
export type NangoCustodyOptions = Readonly<{
  serverUrl: string;
  apiKey: string;
  staticIntegrationId: string;
  requestTimeoutMs?: number;
}>;

const defaultTimeoutMs = 10_000;
/** How long the connected service behind Nango's proxy may take to answer. */
const proxyLimitMs = 60_000;
/** A dispatched write may have run even if Nango cannot return its answer. */
const outage = (cause: unknown, sentWrite = false) =>
  cause instanceof ConnectionsError
    ? cause
    : cause instanceof VeilError
      ? new ConnectionsError(
          cause.code === "invalid_response"
            ? "invalid_response"
            : sentWrite &&
                (cause.code === "cancelled" || cause.code === "unavailable")
              ? "outcome_unknown"
              : "unavailable",
          { cause },
        )
      : new ConnectionsError("unavailable", { cause });
const attempt = <A>(body: () => Promise<A>) =>
  Effect.tryPromise({ try: body, catch: outage });

/**
 * Nango as a `CustodyAdapter`: `put` imports an API-key connection, `inject`
 * sends through Nango's proxy (which attaches the credential) and `remove`
 * deletes the connection. Nango runs no sign-in: the host does, and keeps
 * those tokens itself.
 */
export function createNangoCustody(
  options: NangoCustodyOptions,
): CustodyAdapter {
  const http = createNangoCustodyHttp(options);
  const timeoutMs = options.requestTimeoutMs ?? defaultTimeoutMs;
  const signal = () => AbortSignal.timeout(timeoutMs);
  /** Whether Nango says it no longer holds this connection; any doubt is no. */
  const gone = async (locator: string, from: AbortSignal) => {
    try {
      const answer = await http.read(
        locator,
        options.staticIntegrationId,
        false,
        AbortSignal.any([from, signal()]),
      );
      if (answer.status === 404) return await http.lost(answer);
      await answer.body?.cancel();
      return false;
    } catch {
      return false;
    }
  };
  return {
    put: (address, secret) =>
      attempt(async () => {
        if (address.credential.kind !== "static")
          throw new ConnectionsError("unsupported");
        await http.importCredential(
          {
            integrationId: options.staticIntegrationId,
            locator: address.connectionId,
            teamId: address.ownerId,
            credential: secret,
          },
          signal(),
        );
        return address.connectionId;
      }),
    inject: (address, locator, request) =>
      attempt(async () => {
        if (address.credential.kind !== "static")
          throw new ConnectionsError("unsupported");
        const target = new URL(request.url);
        const headers = new Headers();
        for (const [name, value] of request.headers)
          headers.set(`Nango-Proxy-${name}`, value);
        const contentType = request.headers.get("content-type");
        if (contentType !== null) headers.set("Content-Type", contentType);
        headers.set("Provider-Config-Key", options.staticIntegrationId);
        headers.set("Connection-Id", locator);
        headers.set("Base-Url-Override", target.origin);
        headers.set("Retries", "0");
        const write = !["GET", "HEAD", "OPTIONS"].includes(request.method);
        // A request cancelled before dispatch cannot have changed the service.
        request.signal.throwIfAborted();
        const response = await http
          .call(
            `/proxy${target.pathname}${target.search}`,
            request.signal,
            {
              method: request.method,
              headers,
              body: request.method === "GET" ? null : request.body,
              // Native Node fetch requires this for a stream; Workers accepts it.
              duplex: "half",
            },
            { service: "The connected service", ms: proxyLimitMs },
          )
          .catch((cause: unknown) => {
            throw outage(cause, write);
          });
        // Nango passes the service's own refusals through unchanged, a 404 included.
        // Its proxy answers for a connection it can't use with a 400 `server_error`.
        // The service could send the same words, so Nango itself is asked.
        if (
          response.status === 400 &&
          (await http.refuses(response.clone(), "server_error")) &&
          (await gone(locator, request.signal))
        ) {
          await response.body?.cancel();
          throw new ConnectionsError("reconnect_required");
        }
        // A proxy 5xx cannot prove the connected service refused the request:
        // Nango or its load balancer can produce it before reaching that service.
        // Keep private failure bodies out of the service response and public copy.
        if (response.status >= 500) {
          await response.body?.cancel();
          throw new ConnectionsError(write ? "outcome_unknown" : "unavailable");
        }
        return response;
      }),
    remove: (_address, locator) =>
      attempt(() =>
        http.removeConnection(locator, options.staticIntegrationId, signal()),
      ),
  };
}

const heldKey = Schema.decodeUnknownSync(
  Schema.fromJsonString(
    Schema.Struct({
      credentials: Schema.Struct({ apiKey: Schema.NonEmptyString }),
    }),
  ),
);

/**
 * The pasted keys Nango already holds. The key is fetched here so that the
 * host sends it itself: Nango's proxy pins no address and follows redirects.
 */
export function createNangoHeldKeys(options: NangoCustodyOptions): HeldKeys {
  const http = createNangoCustodyHttp(options);
  const timeoutMs = options.requestTimeoutMs ?? defaultTimeoutMs;
  const signal = () => AbortSignal.timeout(timeoutMs);
  return {
    read: async (locator) => {
      try {
        const answer = await http.read(
          locator,
          options.staticIntegrationId,
          false,
          signal(),
        );
        if (answer.status === 404 && (await http.lost(answer)))
          throw new ConnectionsError("reconnect_required");
        if (!answer.ok) throw new ConnectionsError("unavailable");
        return heldKey(await answer.text()).credentials.apiKey;
      } catch (cause) {
        // A parse failure carries the answer it could not read.
        throw cause instanceof ConnectionsError
          ? cause
          : new ConnectionsError("unavailable");
      }
    },
    remove: (locator) =>
      http.removeConnection(locator, options.staticIntegrationId, signal()),
  };
}
