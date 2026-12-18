import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { startInspection } from "./run";

const request = { selected: undefined, sample: "original", password: "" };
const response = { data: { channel: "sigpdf", reply: { kind: "oversized" } } };
let worker: TestWorker;
class TestWorker {
  constructor() { worker = this; }
  onmessage: ((event: { data: unknown }) => void) | null = null;
  onerror: (() => void) | null = null;
  onmessageerror: (() => void) | null = null;
  terminate = vi.fn();
  postMessage = vi.fn();
}

beforeEach(() => {
  vi.useFakeTimers();
  vi.stubGlobal("Worker", TestWorker);
});

afterEach(() => {
  vi.unstubAllGlobals();
  vi.useRealTimers();
});

test("ignore PDF.js startup messages and stop after a single application reply", async () => {
  const job = startInspection(request);
  expect(worker.postMessage).toHaveBeenCalledWith(request);
  worker.onmessage!({ data: { action: "ready" } });
  expect(worker.terminate).not.toHaveBeenCalled();
  worker.onmessage!(response);
  job.cancel();
  expect(await job.promise).toEqual(response.data.reply);
  expect(worker.terminate).toHaveBeenCalledTimes(1);
  expect(vi.getTimerCount()).toBe(0);
});

test.each(["cancelled", "timeout"])("%s jobs cannot affect a retry", async kind => {
  const job = startInspection(request);
  const previous = worker;
  const late = previous.onmessage!;
  vi.advanceTimersByTime(29999);
  expect(previous.terminate).not.toHaveBeenCalled();
  if (kind === "timeout") vi.advanceTimersByTime(1);
  else job.cancel();
  expect(await job.promise).toEqual({ kind });
  expect(previous.onmessage).toBeNull();
  expect(vi.getTimerCount()).toBe(0);
  const retry = startInspection(request);
  late(response);
  expect(previous.terminate).toHaveBeenCalledTimes(1);
  expect(worker.terminate).not.toHaveBeenCalled();
  worker.onmessage!(response);
  expect(await retry.promise).toEqual(response.data.reply);
});

test.each(["onerror", "onmessageerror"] as const)("clean up on %s", async key => {
  const job = startInspection(request);
  worker[key]!();
  expect(await job.promise).toEqual({ kind: "failed" });
  expect(worker.terminate).toHaveBeenCalledTimes(1);
  expect(vi.getTimerCount()).toBe(0);
});

test("clean up when posting the file throws", async () => {
  vi.stubGlobal("Worker", class extends TestWorker {
    constructor() {
      super();
      this.postMessage.mockImplementation(() => { throw new Error("clone failed"); });
    }
  });
  expect(await startInspection(request).promise).toEqual({ kind: "failed" });
  expect(worker.terminate).toHaveBeenCalledTimes(1);
  expect(vi.getTimerCount()).toBe(0);
});
