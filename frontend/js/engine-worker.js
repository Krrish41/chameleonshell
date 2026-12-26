/**
 * Runs backend/service.py in the browser with Pyodide (CPython compiled to WebAssembly).
 * scripts/build_pages.py puts the runtime and the packed Python files into engine/.
 */
import { loadPyodide } from "../engine/pyodide.mjs";

const folder = new URL("../engine/", import.meta.url).href;

async function prepare() {
  const python = await loadPyodide({ indexURL: folder });
  const packed = await fetch(folder + "engine.zip");
  if (!packed.ok) throw new Error(`engine.zip: ${packed.status}`);
  python.unpackArchive(await packed.arrayBuffer(), "zip");
  const call = python.runPython("from backend.service import call\ncall");
  self.postMessage({ status: "The engine runs in this browser. Nothing you type leaves this page." });
  return call;
}

const ready = prepare();
ready.catch((problem) => self.postMessage({ status: `The engine could not be loaded: ${problem.message}` }));

self.onmessage = async ({ data }) => {
  try {
    const call = await ready;
    self.postMessage({ id: data.id, answer: call(data.name, JSON.stringify(data.args)) });
  } catch (problem) {
    self.postMessage({ id: data.id, error: String(problem.message || problem).trim().split("\n").pop() });
  }
};
