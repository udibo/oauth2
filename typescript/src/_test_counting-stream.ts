export interface CountingStream {
  stream: ReadableStream<Uint8Array>;
  state: { pulled: number; cancelled: boolean };
}

export function countingStream(
  text: string,
  options: { chunkBytes: number; highWaterMark?: number },
): CountingStream {
  const bytes = new TextEncoder().encode(text);
  const state = { pulled: 0, cancelled: false };
  const stream = new ReadableStream<Uint8Array>(
    {
      pull(controller) {
        if (state.pulled >= bytes.byteLength) return controller.close();
        const chunk = bytes.subarray(
          state.pulled,
          state.pulled + options.chunkBytes,
        );
        state.pulled += chunk.byteLength;
        controller.enqueue(chunk);
      },
      cancel() {
        state.cancelled = true;
      },
    },
    options.highWaterMark === undefined
      ? undefined
      : { highWaterMark: options.highWaterMark },
  );
  return { stream, state };
}
