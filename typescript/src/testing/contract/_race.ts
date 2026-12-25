export const CONCURRENT_CALLERS = 8;

export async function drain<T>(calls: Promise<T>[]): Promise<T[]> {
  const results = await Promise.allSettled(calls);
  return results.map((result) => {
    if (result.status === "rejected") throw result.reason;
    return result.value;
  });
}

export function race<T>(
  call: (caller: number) => Promise<T> | T,
): Promise<Awaited<T>[]> {
  return Promise.all(
    Array.from({ length: CONCURRENT_CALLERS }, (_, caller) => call(caller)),
  );
}

export async function settledWithin<T>(
  promise: Promise<T>,
  ms: number,
): Promise<boolean> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timeout = new Promise<false>((resolve) => {
    timer = setTimeout(() => resolve(false), ms);
  });
  try {
    return await Promise.race([
      promise.then(
        () => true,
        () => true,
      ),
      timeout,
    ]);
  } finally {
    clearTimeout(timer);
  }
}
