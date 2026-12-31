/**
 * Live lab: one input line for two terminals, the engine and the static table beside it.
 * Every line on the screen comes from the engine (engine.js). There are no stored answers.
 */
class InteractiveHoneypotLab {
  constructor() {
    this.engineBody = document.getElementById("cs-terminal-body");
    this.staticBody = document.getElementById("static-terminal-body");
    this.input = document.getElementById("terminal-cmd-input");
    this.promptLabel = document.getElementById("cs-prompt-label");
    this.staticPrompt = document.getElementById("static-prompt-label");
    this.treeView = document.getElementById("vst-tree-view");
    this.engineTime = document.getElementById("cs-latency-badge");
    this.staticTime = document.getElementById("static-latency-badge");
    this.history = [];
    this.position = 0;
    this.queue = Promise.resolve();
    this.init();
  }

  init() {
    if (!this.input) return;
    window.csEngine.early();
    this.input.addEventListener("focus", () => window.csEngine.warm(), { once: true });
    this.input.addEventListener("keydown", (event) => {
      if (event.key === "Enter") {
        const command = this.input.value;
        this.input.value = "";
        if (command.trim()) this.execute(command);
      } else if (event.key === "ArrowUp" || event.key === "ArrowDown") {
        event.preventDefault();
        this.position = Math.min(this.history.length, Math.max(0, this.position + (event.key === "ArrowUp" ? -1 : 1)));
        this.input.value = this.history[this.position] || "";
      }
    });
    document.querySelectorAll(".preset-btn[data-cmd]").forEach((button) => {
      button.addEventListener("click", () => this.execute(button.getAttribute("data-cmd")));
    });
    const reset = document.getElementById("lab-reset-btn");
    if (reset) reset.addEventListener("click", () => this.reset(reset));
    const status = document.getElementById("engine-status");
    if (status) window.csEngine.onStatus((text) => { status.textContent = text; });
    if (window.csEngine.hosted) this.treeView.textContent = "Run a command first.";
    else this.refreshTree();
  }

  /** One command after the other, in the order in which they were typed. */
  execute(command) {
    this.history.push(command);
    this.position = this.history.length;
    this.queue = this.queue.then(() => this.run(command));
    return this.queue;
  }

  async run(command) {
    this.append(this.engineBody, `${this.promptLabel.textContent}${command}`, "cmd-echo");
    this.append(this.staticBody, `${this.staticPrompt.textContent}${command}`, "cmd-echo");
    const wait = window.csEngine.ready ? null : this.append(this.engineBody, "", "meta");
    const quiet = wait ? window.csEngine.onStatus((text) => { wait.textContent = `[${text}]`; }) : null;
    try {
      const answer = await window.csEngine.call("execute", command, "both");
      if (wait) { quiet(); wait.remove(); }
      const { execution, mitre, synthesized_rules: rules, prompt } = answer.chameleonshell;
      this.show(this.engineBody, execution);
      const path = execution.path_taken === "fast_path" ? "deterministic path" : `slow path, ${execution.engine}`;
      const found = mitre.matches.length ? ` // ${mitre.technique_id} ${mitre.technique_name}` : "";
      this.append(this.engineBody, `[${execution.latency_ms} ms, ${path}]${found}`, "meta");
      this.engineTime.textContent = `${execution.latency_ms} ms`;
      this.promptLabel.textContent = prompt;

      this.show(this.staticBody, answer.static.execution);
      this.append(this.staticBody, `[${answer.static.execution.latency_ms} ms, table]`, "meta");
      this.staticTime.textContent = `${answer.static.execution.latency_ms} ms`;

      if (window.mitreVisualizer) window.mitreVisualizer.updateTelemetry(mitre, rules);
      await this.refreshTree();
    } catch (problem) {
      if (wait) { quiet(); wait.remove(); }
      this.append(this.engineBody, `[${problem.message}]`, "error");
    }
    [this.engineBody, this.staticBody].forEach((body) => { body.scrollTop = body.scrollHeight; });
  }

  show(body, execution) {
    if (execution.terminal) this.append(body, execution.terminal.replace(/\n$/, ""));
  }

  append(body, text, kind = "") {
    const line = document.createElement("div");
    line.className = `term-line-output ${kind}`;
    line.textContent = text;
    body.appendChild(line);
    while (body.childElementCount > 600) body.firstElementChild.remove();
    return line;
  }

  async reset(button) {
    button.disabled = true;
    try {
      const state = await window.csEngine.call("reset");
      this.promptLabel.textContent = state.prompt;
      this.append(this.engineBody, "[new host: every file, process and score is back at the start]", "meta");
      this.append(this.staticBody, "[new session]", "meta");
      await this.refreshTree();
    } catch (problem) {
      this.append(this.engineBody, `[${problem.message}]`, "error");
    }
    button.disabled = false;
  }

  async refreshTree() {
    if (!this.treeView) return;
    try {
      const data = await window.csEngine.call("tree");
      this.renderTree(data.tree);
      const count = document.getElementById("vst-node-count");
      if (count) count.textContent = `${data.nodes} INODES, ${data.process_count} PROCESSES`;
    } catch (problem) {
      this.treeView.textContent = `The file tree is not available: ${problem.message}`;
    }
  }

  renderTree(root) {
    const list = document.createElement("div");
    const labels = { dir: "[DIR]", file: "[FILE]", link: "[LINK]", sock: "[SOCKET]" };
    const before = this.seen || null;
    let firstChange = null;
    const seen = new Map();
    const walk = (node, depth, parent) => {
      const path = parent === "/" ? `/${node.name}` : `${parent}/${node.name}`;
      const place = depth ? path : "/";
      const mark = `${node.permissions}|${node.size}|${node.sha256 || ""}`;
      seen.set(place, mark);
      const row = document.createElement("div");
      const more = node.target ? ` -> ${node.target}` : `  ${node.permissions}  ${node.size} B${node.sha256 && node.size ? `  sha256 ${node.sha256.slice(0, 8)}` : ""}`;
      row.textContent = `${"  ".repeat(depth)}${labels[node.kind] || "[DEVICE]"} ${depth ? node.name : "/"}${more}`;
      const changed = before && !node.is_dir && before.get(place) !== mark;
      row.style.color = changed ? "var(--accent-emerald)" : node.is_dir ? "var(--accent-volt)" : "var(--text-secondary)";
      if (changed) {
        row.textContent += "  [CHANGED]";
        firstChange = firstChange || row;
      }
      list.appendChild(row);
      (node.children || []).forEach((child) => walk(child, depth + 1, place));
    };
    walk(root, 0, "");
    this.seen = seen;
    this.treeView.replaceChildren(list);
    if (firstChange) this.treeView.scrollTop = firstChange.offsetTop - list.offsetTop - 60;
  }
}

window.InteractiveHoneypotLab = InteractiveHoneypotLab;
