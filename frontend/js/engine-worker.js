/**
 * Runs backend/service.py in the browser with Pyodide (CPython compiled to WebAssembly).
 * scripts/build_pages.py puts the runtime and the packed Python files into engine/.
 */
import { loadPyodide } from "../engine/pyodide.mjs";

const folder = new URL("../engine/", import.meta.url).href;

async function prepare() {
  const files = fetch(folder + "engine.zip").then((answer) => {
    if (!answer.ok) throw new Error(`engine.zip: ${answer.status}`);
    return answer.arrayBuffer();
  });
  const [python, packed] = await Promise.all([loadPyodide({ indexURL: folder }), files]);
  self.postMessage({ step: "Python runs, the engine is starting" });
  python.unpackArchive(packed, "zip");
  const call = python.runPython("from backend.service import call\ncall");
  self.postMessage({ ready: true });
  return call;
}

const ready = prepare();
ready.catch((problem) => self.postMessage({ failed: `The engine could not be loaded: ${problem.message}` }));

self.onmessage = async ({ data }) => {
  try {
    const call = await ready;
    self.postMessage({ id: data.id, answer: call(data.name, JSON.stringify(data.args)) });
  } catch (problem) {
    self.postMessage({ id: data.id, error: String(problem.message || problem).trim().split("\n").pop() });
  }
};
