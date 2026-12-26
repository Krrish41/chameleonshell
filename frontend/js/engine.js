/**
 * The engine behind the pages: window.csEngine.call("execute", "id", "both") -> Promise.
 *
 * A local server answers over HTTP. The published site has no server. There the same Python code
 * runs in this browser, in a worker, from files of this site. It is loaded at the first command.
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
  let status = hosted ? "The engine loads with the first command (about 7 MB, once)." : "Connected to the local server.";
  const waiting = new Map();
  const watchers = new Set();

  function say(text) {
    status = text;
    watchers.forEach((watcher) => watcher(text));
  }

  function start() {
    if (worker) return;
    say("Loading the engine (about 7 MB, once)...");
    worker = new Worker(`${base}/js/engine-worker.js`, { type: "module" });
    worker.onmessage = ({ data }) => {
      if (data.status) {
        say(data.status);
        return;
      }
      const call = waiting.get(data.id);
      waiting.delete(data.id);
      if (!call) return;
      if (data.error) call.reject(new Error(data.error));
      else call.resolve(JSON.parse(data.answer));
    };
    worker.onerror = () => {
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

  window.csEngine = {
    hosted,
    call: (name, ...args) => (hosted ? inBrowser(name, args) : overHttp(name, args)),
    warm: () => { if (hosted) start(); },
    onStatus: (watcher) => { watchers.add(watcher); watcher(status); }
  };
})();
