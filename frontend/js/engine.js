/**
 * The engine behind the pages: window.csEngine.call("execute", "id", "both") -> Promise.
 *
 * A local server answers over HTTP. The published site has no server. There the same Python code
 * runs in this browser, in a worker, from files of this site. early() starts it when the page is loaded,
 * so that it is ready before the first command.
 */
(function () {
  const base = window.__BASE_PATH__ || "";
  const hosted = window.__HOSTED__ === true;

  const routes = {
    state: () => null,
    execute: (command, target) => ["POST", "/api/terminal/execute", { command, target: target || "both" }],
    reset: () => ["POST", "/api/terminal/reset"],
    tree: () => ["GET", "/api/vst/tree"],
    tactics: () => ["GET", "/api/mitre/tactics"],
    synthesize: (command, techniqueId) => ["POST", "/api/rules/synthesize", { command, technique_id: techniqueId }],
    run_campaign: (key) => ["POST", `/api/campaigns/${encodeURIComponent(key)}/run`],
    replay: (key) => ["GET", `/api/sessions/replay?key=${encodeURIComponent(key)}`],
    scenario: (key) => ["POST", `/api/scenarios/${encodeURIComponent(key)}/run`]
  };

  async function overHttp(name, args) {
    const [method, path, body] = routes[name](...args);
    const answer = await fetch(base + path, {
      method,
      headers: body ? { "Content-Type": "application/json" } : {},
      body: body ? JSON.stringify(body) : undefined
    });
    if (!answer.ok) {
      const problem = await answer.json().catch(() => ({}));
      throw new Error(typeof problem.detail === "string" ? problem.detail : `The server answered ${answer.status}`);
    }
    return answer.json();
  }

  let worker = null;
  let nextId = 1;
  let status = hosted ? "The engine is not running yet. It starts in this browser (about 7 MB, once)." : "Connected to the local server.";
  let ready = !hosted;
  const waiting = new Map();
  const watchers = new Set();

  function say(text) {
    status = text;
    watchers.forEach((watcher) => watcher(text));
  }

  function start() {
    if (worker) return;
    const began = performance.now();
    let step = "Loading Python for this browser (about 7 MB, once)";
    const tell = () => {
      const seconds = Math.round((performance.now() - began) / 1000);
      say(seconds < 60 ? `${step}: ${seconds} s.` : `${step}: ${seconds} s. This computer needs unusually long. Your command runs as soon as the engine is ready.`);
    };
    tell();
    const clock = setInterval(tell, 1000);
    worker = new Worker(`${base}/js/engine-worker.js`, { type: "module" });
    worker.onmessage = ({ data }) => {
      if (data.step) {
        step = data.step;
        tell();
        return;
      }
      if (data.ready || data.failed) {
        clearInterval(clock);
        ready = !!data.ready;
        say(data.failed || "The engine runs in this browser. Nothing you type leaves this page.");
        return;
      }
      const call = waiting.get(data.id);
      waiting.delete(data.id);
      if (!call) return;
      if (data.error) call.reject(new Error(data.error));
      else call.resolve(JSON.parse(data.answer));
    };
    worker.onerror = () => {
      clearInterval(clock);
      ready = false;
      say("The engine could not be loaded. Check the connection and try again.");
      waiting.forEach((call) => call.reject(new Error(status)));
      waiting.clear();
      worker.terminate();
      worker = null;
    };
  }

  function inBrowser(name, args) {
    start();
    return new Promise((resolve, reject) => {
      const id = nextId++;
      waiting.set(id, { resolve, reject });
      worker.postMessage({ id, name, args });
    });
  }

  /** Starts the engine when the page is loaded and idle, but not on a phone or where data is scarce. */
  function early() {
    const line = navigator.connection || {};
    if (!hosted || line.saveData || /2g|3g/.test(line.effectiveType || "") || !matchMedia("(hover: hover) and (pointer: fine)").matches) return;
    const idle = window.requestIdleCallback || ((run) => setTimeout(run, 500));
    const begin = () => setTimeout(() => idle(start, { timeout: 3000 }), 1000);
    if (document.readyState === "complete") begin();
    else window.addEventListener("load", begin, { once: true });
  }

  window.csEngine = {
    hosted,
    early,
    get ready() { return ready; },
    call: (name, ...args) => (hosted ? inBrowser(name, args) : overHttp(name, args)),
    warm: () => { if (hosted) start(); },
    /** Calls watcher(text) now and at every change. Returns a function that ends it. */
    onStatus: (watcher) => { watchers.add(watcher); watcher(status); return () => watchers.delete(watcher); }
  };
})();
