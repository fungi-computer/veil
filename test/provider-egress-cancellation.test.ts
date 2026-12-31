import { setImmediate as nextTask } from "node:timers/promises";
import { setFlagsFromString } from "node:v8";
import { runInNewContext } from "node:vm";
import { expect, it } from "vitest";
import { z } from "zod";
import { createProviderEgress } from "../src/provider-egress.js";

setFlagsFromString("--expose-gc");
// SAFETY: the flag above exposes V8's collector in this test's new context.
const gc = runInNewContext("gc") as () => void;

async function collectGarbage(): Promise<void> {
  const unheld = new WeakRef({});
  for (let pass = 0; pass < 3; pass += 1) {
    await nextTask();
    gc();
  }
  expect(unheld.deref()).toBeUndefined();
}

const ofac =
  "https://sanctionslistservice.ofac.treas.gov/api/PublicationPreview/exports/SDN.XML";
const download =
  "https://wc2h-sls-prod-public-published.s3.us-gov-west-1.amazonaws.com/Published/fixture/SDN.XML";

it.each(["provider", "keyed", "screening", "screening download"] as const)(
  "cancels the %s fetch after its temporary Request is collected",
  async (kind) => {
    const entered = Promise.withResolvers<undefined>();
    const cancelled = new Error("caller stopped");
    let received: AbortSignal | undefined;
    let requests = 0;
    const transport: typeof globalThis.fetch = (input, init) => {
      requests += 1;
      if (kind === "screening download" && requests === 1)
        return Promise.resolve(
          new Response(null, {
            status: 302,
            headers: { location: download },
          }),
        );
      // Like Fetch, init overrides a Request's signal. Retain the signal, not
      // the Request or its controller: collecting the latter is the fault.
      received =
        init?.signal ?? (input instanceof Request ? input.signal : undefined);
      if (received === undefined) throw new Error("Missing cancellation");
      const signal = received;
      entered.resolve(undefined);
      return new Promise((_resolve, reject) => {
        const abort = () => {
          reject(cancelled);
        };
        if (signal.aborted) abort();
        else signal.addEventListener("abort", abort, { once: true });
      });
    };
    const bindings = {
      CAMEL_API_KEY: "synthetic",
      SANCTIONS_SDN_URL: ofac,
      KEYED_URL: "https://supplier.example/",
      KEYED_KEY: "synthetic",
    };
    const egress = createProviderEgress(bindings, {
      fetch: transport,
      keyed: {
        receipt: {
          urlBinding: "KEYED_URL",
          keyBinding: "KEYED_KEY",
          accepts: (url) => url.href === "https://supplier.example/",
          credential: { in: "query", name: "key" },
          body: z.object({}),
        },
      },
    });
    const caller = new AbortController();
    const pending =
      kind === "provider"
        ? egress.fetch("camel", "https://stream.camelai.com/v1/responses", {
            signal: caller.signal,
          })
        : kind === "keyed"
          ? egress.fetch("receipt", "https://supplier.example/", {
              method: "POST",
              body: "{}",
              signal: caller.signal,
            })
          : egress.fetch("sanctions-screen", ofac, {
              signal: caller.signal,
            });
    await entered.promise;
    await collectGarbage();
    caller.abort(cancelled);
    // Fail immediately on lost propagation, rather than hanging this proof.
    expect(received?.aborted).toBe(true);
    await expect(pending).rejects.toThrow();
    expect(requests).toBe(kind === "screening download" ? 2 : 1);
  },
);
