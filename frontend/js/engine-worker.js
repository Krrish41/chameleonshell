/**
 * Runs backend/service.py in the browser with Pyodide (CPython compiled to WebAssembly).
 * scripts/build_pages.py puts the runtime and the packed Python files into engine/. The two ZIP archives there
 * end in .pack, because download managers take files that end in .zip away from the page.
 */
import { loadPyodide } from "../engine/pyodide.mjs";

const folder = new URL("../engine/", import.meta.url).href;

/** Pyodide only logs it when one of its files is missing, and then waits for ever. So every download is checked here. */
const download = self.fetch;
let stop;
const lost = new Promise((_, reject) => { stop = reject; });
self.fetch = async (address, options) => {
  const name = String(address.url || address).split("/").pop();
  try {
    const answer = await download.call(self, address, options);
    if (!answer.ok || answer.status === 204) throw new Error(`${name}, status ${answer.status}`);
    if (!name.endsWith(".pack")) return answer;
    const data = await answer.arrayBuffer();
    if (!data.byteLength) throw new Error(`${name} is empty`);
    return new Response(data);
  } catch (problem) {
    stop(problem);
    throw problem;
  }
};

async function prepare() {
  const files = fetch(folder + "engine.pack").then((answer) => answer.arrayBuffer());
  const runtime = loadPyodide({ indexURL: folder, stdLibURL: folder + "python_stdlib.pack" });
  const [python, packed] = await Promise.race([Promise.all([runtime, files]), lost]);
  self.postMessage({ step: "Python runs, the engine is starting" });
  python.unpackArchive(packed, "zip");
  const call = python.runPython("from backend.service import call\ncall");
  self.postMessage({ ready: true });
  return call;
}

const ready = prepare().catch((problem) => { throw new Error(`The engine could not be loaded: ${problem.message}`); });
ready.catch((problem) => self.postMessage({ failed: problem.message }));

self.onmessage = async ({ data }) => {
  try {
    const call = await ready;
    self.postMessage({ id: data.id, answer: call(data.name, JSON.stringify(data.args)) });
  } catch (problem) {
    self.postMessage({ id: data.id, error: String(problem.message || problem).trim().split("\n").pop() });
  }
};
