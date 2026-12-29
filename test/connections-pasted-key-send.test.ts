import * as Effect from "effect/Effect";
import { describe, expect, it } from "vitest";
import {
  ConnectionsError,
  createSealedCustody,
  type CustodyAddress,
  type HeldKeys,
} from "../src/connections/index.js";
import { PublicFetchError } from "../src/public-fetch.js";

const address: CustodyAddress = {
  ownerId: "owner-1",
  connectionId: "conn-1",
  credential: { kind: "static", placement: "bearer" },
};
const held: HeldKeys = {
  read: () => Promise.reject(new Error("unused")),
  remove: () => Promise.resolve("absent"),
};

/** A new pasted key sent through sealed custody. */
function send(
  method: string,
  upstream: () => Promise<Response>,
  host: Readonly<{ held?: HeldKeys }> = { held },
) {
  const limits: (number | undefined)[] = [];
  const custody = createSealedCustody({
    vault: {
      put: () => Promise.resolve({ credentialId: "cred-1" }),
      withSecret: (_id, action) => Promise.resolve(action("pasted")),
      remove: () => Promise.resolve("deleted"),
    },
    send: (_request, limitMs) => {
      limits.push(limitMs);
      return upstream();
    },
    ...host,
  });
  const answer = Effect.runPromise(
    custody.inject(
      address,
      "cred-1",
      new Request("https://api.example.com/v1/pets", { method }),
    ),
  );
  return { answer, limits };
}
const code = (answer: Promise<Response>) =>
  answer.then(
    (response) => `status:${String(response.status)}`,
    (error: unknown) =>
      error instanceof ConnectionsError ? error.code : "other",
  );
const cut = (stage: "dns" | "connect" | "send" | "response") => () =>
  Promise.reject(new PublicFetchError("unavailable", stage));

describe("a pasted key's send", () => {
  it.each([
    ["POST", "send", "outcome_unknown"],
    ["POST", "response", "outcome_unknown"],
    ["DELETE", "response", "outcome_unknown"],
    ["POST", "dns", "unavailable"],
    ["POST", "connect", "unavailable"],
    ["GET", "response", "unavailable"],
  ] as const)("%s cut at %s is %s", async (method, stage, expected) => {
    expect(await code(send(method, cut(stage)).answer)).toBe(expected);
  });

  it.each([
    ["POST", "outcome_unknown"],
    ["GET", "unavailable"],
  ])(
    "answers a 5xx to a %s as %s where Nango used to",
    async (method, expected) => {
      const answer = () => Promise.resolve(new Response("", { status: 503 }));
      expect(await code(send(method, answer).answer)).toBe(expected);
      expect(await code(send(method, answer, {}).answer)).toBe("status:503");
    },
  );

  it("gives the service 60 seconds, as Nango's proxy did", async () => {
    const sent = send("POST", () => Promise.resolve(new Response("ok")));
    await sent.answer;
    expect(sent.limits).toEqual([60_000]);
  });
});
