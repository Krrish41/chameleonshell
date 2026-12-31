/**
 * ATT&CK matrix, risk score and the rules of the last command.
 * The matrix is the catalogue of the classifier. A technique lights up when a command matches it,
 * and a click shows what it means.
 */
class MITREMatrixVisualizer {
  constructor() {
    this.grid = document.getElementById("mitre-tactics-grid");
    this.score = document.getElementById("mitre-risk-score-val");
    this.bar = document.getElementById("mitre-risk-score-bar");
    this.box = document.getElementById("rule-display-box");
    this.copyButton = document.getElementById("copy-rule-btn");
    this.rules = null;
    this.format = "snort3";
    this.init();
  }

  async init() {
    const tabs = document.querySelectorAll(".rule-tab-btn");
    tabs.forEach((tab) => {
      tab.addEventListener("click", () => {
        tabs.forEach((other) => other.classList.toggle("active", other === tab));
        this.format = tab.getAttribute("data-format");
        this.renderRule();
      });
    });
    this.copyButton.addEventListener("click", () => window.csCopy(this.box.textContent, this.copyButton));
    try {
      // The build stores the catalogue as a file, so that the matrix does not wait for the engine.
      const data = window.csEngine.hosted
        ? await (await fetch(`${window.__BASE_PATH__ || ""}/assets/attack-matrix.json`)).json()
        : await window.csEngine.call("tactics");
      this.renderGrid(data.tactics, data.techniques);
    } catch (problem) {
      this.grid.textContent = `The matrix is not available: ${problem.message}`;
    }
  }

  renderGrid(tactics, techniques) {
    const columns = Object.entries(tactics).map(([tacticId, tactic]) => {
      const column = document.createElement("div");
      column.className = "tactic-column";
      const header = document.createElement("div");
      header.className = "tactic-header";
      header.innerText = `${tacticId}\n${tactic.name}`;
      column.appendChild(header);
      Object.entries(techniques).filter(([, technique]) => technique.tactic === tacticId).forEach(([id, technique]) => {
        const chip = document.createElement("button");
        chip.className = "technique-chip";
        chip.id = `tech-chip-${id.replace(".", "-")}`;
        chip.textContent = `${id} ${technique.name}`;
        chip.addEventListener("click", () => {
          this.box.textContent = `# ${id} ${technique.name}\n# ${tacticId} ${tactic.name}, weight ${technique.weight}\n\n${technique.description}`;
          this.copyButton.hidden = true;
        });
        column.appendChild(chip);
      });
      return column;
    });
    this.grid.replaceChildren(...columns);
  }

  updateTelemetry(record, rules) {
    const score = record.cumulative_risk_score || 0;
    this.score.textContent = `${score.toFixed(1)} / 100`;
    this.bar.style.width = `${Math.min(100, score)}%`;
    this.bar.style.background = score >= 70 ? "var(--accent-crimson)" : score >= 40 ? "var(--accent-amber)" : "var(--accent-volt)";
    record.matches.forEach((match, index) => {
      const chip = document.getElementById(`tech-chip-${match.technique_id.replace(".", "-")}`);
      if (!chip) return;
      chip.classList.add("active-trigger");
      const column = chip.parentElement;
      const within = (inner, outer, side) => inner.getBoundingClientRect()[side] - outer.getBoundingClientRect()[side];
      column.scrollTop += within(chip, column, "top") - column.firstChild.offsetHeight - 8;
      if (index === 0) this.grid.scrollLeft += within(column, this.grid, "left");
    });
    this.rules = rules;
    this.renderRule();
  }

  renderRule() {
    if (!this.rules) return;
    const rule = this.rules;
    const names = { snort3: "Snort 3", modsecurity: "ModSecurity", nftables: "nftables and iptables" };
    const text = this.format === "nftables" ? [rule.nftables, rule.iptables].filter(Boolean).join("\n\n") : rule[this.format];
    const why = rule.reason || (rule.notes && rule.notes[0]) || "This command has nothing that this kind of rule could match.";
    this.box.textContent = text
      ? `# ${names[this.format]}, ${rule.technique_id} ${rule.technique_name}\n# ${rule.timestamp}, attacker ${rule.attacker_ip}\n\n${text}`
      : `# ${names[this.format]}: no rule for this command\n# ${why}`;
    this.copyButton.hidden = !text;
  }
}

window.MITREMatrixVisualizer = MITREMatrixVisualizer;
