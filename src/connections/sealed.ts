import { Buffer } from "node:buffer";
import * as Effect from "effect/Effect";
import * as Schema from "effect/Schema";
import { createKnownValueRedactor } from "../redaction.js";
import { oauthBundleJson } from "./oauth.js";
import {
  ConnectionsError,
  type Credential,
  type CustodyAdapter,
  type CustodyAddress,
  type CustodyObserver,
  type HeldKeys,
  type Placement,
} from "./contract.js";

/**
 * The slice of Veil's one credential store (`createCredentialStore`) that sealed
 * custody needs: ciphertext at rest, the secret released only into a callback.
 */
export type CredentialVault = Readonly<{
  put: (input: {
    kind: string;
    label: string;
    secret: string;
  }) => Promise<{ credentialId: string }>;
  withSecret: <T>(
    credentialId: string,
    action: (secret: string) => Promise<T> | T,
  ) => Promise<T>;
  remove: (credentialId: string) => Promise<"deleted" | "absent">;
}>;

/** Where a static secret rides on the final request. */
function applyPlacement(
  request: Request,
  placement: Placement,
  secret: string,
): Request {
  const headers = new Headers(request.headers);
  if (placement === "bearer") headers.set("authorization", `Bearer ${secret}`);
  else if (placement === "basic")
    headers.set("authorization", `Basic ${btoa(secret)}`);
  else if ("query" in placement) {
    const target = new URL(request.url);
    target.searchParams.set(placement.query, secret);
    return new Request(target.href, request);
  } else headers.set(placement.header, secret);
  return new Request(request, { headers });
}

const failure = Schema.decodeUnknownSync(
  Schema.Struct({ code: Schema.String }),
);
const refusal = (cause: unknown) => {
  if (cause instanceof ConnectionsError) return cause;
  try {
    const { code } = failure(cause);
    return new ConnectionsError(
      code === "absent" || code === "denied"
        ? "reconnect_required"
        : "unavailable",
      { cause },
    );
  } catch {
    return new ConnectionsError("unavailable", { cause });
  }
};

/** The secret values that go out with a request: what an echo would repeat. */
function placed(credential: Credential, secret: string): string[] {
  if (credential.kind !== "oauth") return [secret];
  const bundle = Schema.decodeUnknownOption(oauthBundleJson)(secret);
  if (bundle._tag === "None" || bundle.value.tokens === undefined)
    throw new ConnectionsError("reconnect_required");
  const { access_token: access, refresh_token: refresh } = bundle.value.tokens;
  return refresh === undefined ? [access] : [access, refresh];
}

/** Attach the sealed secret the way the credential says. */
function authorized(
  credential: Credential,
  secret: string,
  request: Request,
): Request {
  if (credential.kind === "static")
    return applyPlacement(request, credential.placement, secret);
  if (credential.kind === "none") return request;
  const bundle = Schema.decodeUnknownOption(oauthBundleJson)(secret);
  if (bundle._tag === "None" || bundle.value.tokens === undefined)
    throw new ConnectionsError("reconnect_required");
  return applyPlacement(request, "bearer", bundle.value.tokens.access_token);
}

/** Body framing that the redacted body no longer matches. */
const bodyFraming = new Set(["content-length", "content-encoding"]);

/**
 * The upstream response with every echo of `secrets` masked: in each encoding
 * Veil's redactor registers, in headers (dropped) and across body chunks. The
 * body is read as Latin-1, one code unit per byte, so the bytes around a
 * masked value pass through unchanged. If the redactor cannot settle, the
 * body errors rather than flush raw bytes.
 */
async function echoChecked(
  response: Response,
  secrets: readonly string[],
  observer: CustodyObserver | undefined,
): Promise<Response> {
  const redactor = createKnownValueRedactor(secrets);
  let reported = false;
  const report = () => {
    if (reported) return;
    reported = true;
    observer?.echoed();
  };
  const headers = new Headers();
  for (const [name, value] of response.headers) {
    if (bodyFraming.has(name)) continue;
    if (await redactor.contains(value)) report();
    else headers.append(name, value);
  }
  if (response.body === null)
    return new Response(null, {
      status: response.status,
      statusText: response.statusText,
      headers,
    });
  const stream = redactor.stream();
  const settle = (result: Awaited<ReturnType<typeof stream.write>>) => {
    if (result.status === "unavailable")
      throw new ConnectionsError("unavailable");
    if (result.status === "redacted") report();
    return Buffer.from(result.text, "latin1");
  };
  const body = response.body.pipeThrough(
    new TransformStream<Uint8Array, Uint8Array>({
      async transform(chunk, controller) {
        const settled = settle(
          await stream.write(Buffer.from(chunk).toString("latin1")),
        );
        if (settled.byteLength > 0) controller.enqueue(settled);
      },
      async flush(controller) {
        const settled = settle(await stream.finish());
        if (settled.byteLength > 0) controller.enqueue(settled);
      },
    }),
  );
  return new Response(body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

/** How long a service may take over a pasted key's request. */
const pastedKeySendMs = 60_000;
/** A refusal from before anything was written to the service. */
const unsent = Schema.decodeUnknownOption(
  Schema.Struct({
    name: Schema.Literal("PublicFetchError"),
    stage: Schema.Literals(["address", "dns", "connect"]),
  }),
);

/**
 * Send a pasted key's request. A write that may have left may have run,
 * whatever came back, so it is never reported as safe to repeat.
 */
async function sendPastedKey(
  send: (request: Request, limitMs?: number) => Promise<Response>,
  request: Request,
  serverErrorsRefused: boolean,
): Promise<Response> {
  request.signal.throwIfAborted();
  const write = !["GET", "HEAD", "OPTIONS"].includes(request.method);
  let response: Response;
  try {
    response = await send(request, pastedKeySendMs);
  } catch (cause) {
    if (cause instanceof ConnectionsError) throw cause;
    throw new ConnectionsError(
      write && unsent(cause)._tag === "None"
        ? "outcome_unknown"
        : "unavailable",
      { cause },
    );
  }
  if (serverErrorsRefused && response.status >= 500) {
    await response.body?.cancel();
    throw new ConnectionsError(write ? "outcome_unknown" : "unavailable");
  }
  return response;
}

/** Default custody: a thin adapter over the shared credential store. `send` is the checked public transport. */
export function createSealedCustody(options: {
  vault: CredentialVault;
  send: (request: Request, limitMs?: number) => Promise<Response>;
  held?: HeldKeys | undefined;
}): CustodyAdapter {
  const { held } = options;
  /**
   * An earlier release left some pasted keys with Nango, under the
   * connection's own id; clearing one since changes its kind, not where it is.
   */
  const heldElsewhere = (address: CustodyAddress, locator: string) => {
    if (locator !== address.connectionId) return undefined;
    // Without Nango's settings the key can't be reached. Never call it gone:
    // a removal has to stay queued until they are back.
    if (held === undefined) throw new ConnectionsError("unavailable");
    return held;
  };
  const withSecret = <T>(
    address: CustodyAddress,
    locator: string,
    action: (secret: string) => Promise<T> | T,
  ): Promise<T> => {
    const holder =
      address.credential.kind === "static"
        ? heldElsewhere(address, locator)
        : undefined;
    return holder === undefined
      ? options.vault.withSecret(locator, action)
      : holder.read(locator).then(action);
  };
  return {
    put: (address, secret) =>
      Effect.tryPromise({
        try: async () =>
          (
            await options.vault.put({
              kind: "connection",
              label: address.connectionId,
              secret,
            })
          ).credentialId,
        catch: refusal,
      }),
    inject: (address, locator, request, observer) =>
      address.credential.kind === "none"
        ? Effect.tryPromise({
            try: () => options.send(request),
            catch: refusal,
          })
        : Effect.tryPromise({
            try: () =>
              withSecret(address, locator, async (secret) => {
                const placedOn = authorized(
                  address.credential,
                  secret,
                  request,
                );
                // A Hub that sent pasted keys through Nango refused a 5xx.
                const response =
                  address.credential.kind === "static"
                    ? await sendPastedKey(
                        options.send,
                        placedOn,
                        held !== undefined,
                      )
                    : await options.send(placedOn);
                // A bound host could echo back what was placed on the request.
                return await echoChecked(
                  response,
                  placed(address.credential, secret),
                  observer,
                );
              }),
            catch: refusal,
          }),
    open: (address, locator) =>
      Effect.tryPromise({
        try: () => withSecret(address, locator, (secret) => secret),
        catch: refusal,
      }),
    remove: (address, locator) =>
      Effect.tryPromise({
        try: () =>
          (heldElsewhere(address, locator) ?? options.vault).remove(locator),
        catch: refusal,
      }),
  };
}
