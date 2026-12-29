import { ConnectionsError, connectionResponseLimit } from "./contract.js";

/**
 * An MCP answer under the same size cap an API call has, and under a time
 * bound: the body errors instead of running on. It stays a stream, since a
 * server may hold one open.
 */
export function boundedResponse(
  response: Response,
  deadline: AbortSignal,
  settled: () => void,
): Response {
  if (response.body === null) {
    settled();
    return response;
  }
  const reader: ReadableStreamDefaultReader<Uint8Array> =
    response.body.getReader();
  let size = 0;
  let expire: () => void;
  const stop = () => {
    deadline.removeEventListener("abort", expire);
    settled();
  };
  /** Whether the source closes cleanly says nothing more to anyone. */
  const release = async () => {
    await Promise.allSettled([reader.cancel()]);
  };
  const body = new ReadableStream<Uint8Array>({
    start(controller) {
      expire = () => {
        const late = new ConnectionsError("unavailable");
        stop();
        controller.error(late);
        void release();
      };
      deadline.addEventListener("abort", expire);
    },
    async pull(controller) {
      try {
        const next = await reader.read();
        // Already answered with the refusal.
        if (deadline.aborted) return;
        if (next.done) {
          stop();
          controller.close();
          return;
        }
        size += next.value.byteLength;
        if (size > connectionResponseLimit)
          throw new ConnectionsError("too_large");
        controller.enqueue(next.value);
      } catch (cause) {
        stop();
        controller.error(cause);
        await release();
      }
    },
    async cancel(reason) {
      stop();
      await reader.cancel(reason);
    },
  });
  return new Response(body, {
    status: response.status,
    statusText: response.statusText,
    headers: response.headers,
  });
}
