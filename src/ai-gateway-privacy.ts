/**
 * Keep AI Gateway usage metadata, but never its request/response payloads.
 * Headers owns case folding and duplicate replacement; a caller cannot opt in.
 * Workers AI forwards this dictionary through its supported `extraHeaders`.
 */
export function aiGatewayHeaders(
  input?: ConstructorParameters<typeof Headers>[0],
): Record<string, string> {
  const headers = new Headers(input);
  headers.set("cf-aig-collect-log-payload", "false");
  return Object.fromEntries(headers);
}
