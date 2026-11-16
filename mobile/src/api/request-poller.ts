type Options<T> = {
  load: (signal: AbortSignal) => Promise<T>;
  onResult: (value: T) => void;
  onError: () => void;
  onChecking: () => void;
  onPause: () => void;
};

// Only reads pending requests. It never retries an approval or other mutation.
export function createRequestPoller<T>(options: Options<T>) {
  let running = false, disposed = false, generation = 0, failures = 0;
  let next: ReturnType<typeof setTimeout> | undefined;
  let deadline: ReturnType<typeof setTimeout> | undefined;
  let controller: AbortController | undefined;

  function invalidate() {
    generation++;
    clearTimeout(next); clearTimeout(deadline);
    next = undefined; deadline = undefined;
    controller?.abort(); controller = undefined;
  }

  function poll() {
    if (!running || disposed) return;
    const ticket = ++generation;
    const request = new AbortController(); controller = request;
    const current = () => running && !disposed && ticket === generation;
    function finish(ok: boolean, value?: T) {
      if (!current()) return;
      // Invalidates late results, including transports that ignore abort().
      generation++;
      clearTimeout(deadline); deadline = undefined;
      controller = undefined;
      if (ok) { failures = 0; options.onResult(value as T); }
      else { failures++; options.onError(); }
      const delay = ok ? 3000 : Math.min(3000 * 2 ** Math.min(failures - 1, 4), 30000);
      next = setTimeout(poll, delay);
    }
    deadline = setTimeout(() => { finish(false); request.abort(); }, 8000);
    // Catch synchronous errors as well as rejected requests.
    void Promise.resolve().then(() => {
      if (!current()) return;
      return options.load(request.signal);
    }).then(value => { if (current()) finish(true, value as T); }, () => finish(false));
  }

  return {
    setActive(active: boolean) {
      if (disposed || running === active) return;
      running = active; invalidate();
      if (active) { failures = 0; options.onChecking(); poll(); }
      else options.onPause();
    },
    dispose() { disposed = true; running = false; invalidate(); },
  };
}
