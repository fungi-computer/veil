import { answerWithin, NoAnswerError } from "@fungi.computer/cairn/deadline";
import * as Schema from "effect/Schema";
import { VeilError } from "./index.js";

const importedSchema = Schema.Struct({ connection_id: Schema.NonEmptyString });
const deletedSchema = Schema.Struct({ success: Schema.Literal(true) });
const absentSchema = Schema.Struct({
  error: Schema.Struct({ code: Schema.Literal("unknown_connection") }),
});

/** Nango's own 404 for a connection it does not hold. */
const goneSchema = Schema.fromJsonString(
  Schema.Struct({
    error: Schema.Struct({
      code: Schema.Literals(["not_found", "unknown_connection"]),
    }),
  }),
);

const refusalSchema = Schema.Struct({
  error: Schema.Struct({ code: Schema.String }),
});

/** Nango's own error bodies are far smaller than this. */
const refusalBytes = 64 * 1024;
/** The whole of a short body as text. */
const shortText = async (response: Response): Promise<string> => {
  const reader: ReadableStreamDefaultReader<Uint8Array> | undefined =
    response.body?.getReader();
  const decoder = new TextDecoder();
  let size = 0;
  let text = "";
  for (;;) {
    const next = await reader?.read();
    if (next === undefined || next.done) return text + decoder.decode();
    size += next.value.byteLength;
    if (size > refusalBytes) {
      // On a clone this settles only once the other copy is read or dropped.
      void Promise.allSettled([reader?.cancel()]);
      throw new VeilError("invalid_response");
    }
    text += decoder.decode(next.value, { stream: true });
  }
};

/** A token read, an import or a delete answers in seconds. */
const controlLimitMs = 20_000;

/** Shared Nango API-key transport policy for private credential custodians. */
export function createNangoCustodyHttp(
  options: Readonly<{
    serverUrl: string;
    apiKey: string;
  }>,
) {
  let server: URL;
  try {
    server = new URL(options.serverUrl);
  } catch {
    throw new VeilError("invalid_input");
  }
  if (
    !options.apiKey ||
    server.username ||
    server.password ||
    server.search ||
    server.hash ||
    server.pathname !== "/" ||
    !(
      server.protocol === "https:" ||
      (server.protocol === "http:" &&
        ["localhost", "127.0.0.1", "[::1]"].includes(server.hostname))
    )
  )
    throw new VeilError("invalid_input");

  const call = async (
    path: string,
    signal: AbortSignal,
    init: RequestInit & { headers?: Headers },
    /** Longer only where Nango forwards to the connected service. */
    limit: Readonly<{ service: string; ms: number }> = {
      service: "The connection service",
      ms: controlLimitMs,
    },
  ): Promise<Response> => {
    const headers = init.headers ?? new Headers();
    headers.set("Authorization", `Bearer ${options.apiKey}`);
    try {
      return await answerWithin({ ...limit, signal }, (bounded) =>
        fetch(new URL(path, server), {
          ...init,
          headers,
          signal: bounded,
          redirect: "manual",
        }),
      );
    } catch (error) {
      throw new VeilError(
        signal.aborted ? "cancelled" : "unavailable",
        error instanceof NoAnswerError ? error : undefined,
      );
    }
  };

  const text = async (response: Response, signal: AbortSignal) => {
    try {
      return await response.text();
    } catch {
      throw new VeilError(signal.aborted ? "cancelled" : "unavailable");
    }
  };

  const decode = <A, I>(schema: Schema.Codec<A, I>, raw: string): A => {
    try {
      return Schema.decodeUnknownSync(Schema.fromJsonString(schema))(raw);
    } catch {
      throw new VeilError("invalid_response");
    }
  };

  /** Whether this is Nango's own error body with this code; any doubt is no. */
  const refuses = async (
    response: Response,
    code: string,
  ): Promise<boolean> => {
    try {
      const own = decode(refusalSchema, await shortText(response));
      return own.error.code === code;
    } catch {
      return false;
    }
  };
  /** Read one connection from Nango. The credential in the answer is the caller's to read or drop. */
  const read = (
    locator: string,
    integrationId: string,
    fresh: boolean,
    signal: AbortSignal,
  ) => {
    const query = new URLSearchParams({ provider_config_key: integrationId });
    if (fresh) query.set("force_refresh", "true");
    return call(
      `/connection/${encodeURIComponent(locator)}?${query.toString()}`,
      signal,
      {},
    );
  };
  /** Only Nango's `not_found` for a connection says it no longer holds it. */
  const lost = async (answer: Response): Promise<boolean> =>
    answer.status === 404 && (await refuses(answer, "not_found"));

  return {
    refuses,
    read,
    lost,
    async importCredential(
      input: Readonly<{
        integrationId: string;
        locator: string;
        teamId: string;
        credential: string;
      }>,
      signal: AbortSignal,
    ): Promise<void> {
      const response = await call("/connections", signal, {
        method: "POST",
        headers: new Headers({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          provider_config_key: input.integrationId,
          connection_id: input.locator,
          credentials: { type: "API_KEY", apiKey: input.credential },
          tags: { veil_team_id: input.teamId },
        }),
      });
      const raw = await text(response, signal);
      if (!response.ok) throw new VeilError("unavailable");
      const imported = decode(importedSchema, raw);
      if (imported.connection_id !== input.locator)
        throw new VeilError("invalid_response");
    },
    async removeConnection(
      locator: string,
      integrationId: string,
      signal: AbortSignal,
    ): Promise<"deleted" | "absent"> {
      const query = new URLSearchParams({ provider_config_key: integrationId });
      const response = await call(
        `/connections/${encodeURIComponent(locator)}?${query.toString()}`,
        signal,
        { method: "DELETE" },
      );
      const raw = await text(response, signal);
      if (response.status === 400) {
        decode(absentSchema, raw);
        return "absent";
      }
      // A 404 in anyone else's words (a wrong address) settles nothing.
      if (
        response.status === 404 &&
        Schema.decodeUnknownOption(goneSchema)(raw)._tag === "Some"
      )
        return "absent";
      if (!response.ok) throw new VeilError("unavailable");
      decode(deletedSchema, raw);
      return "deleted";
    },
    call,
  };
}
