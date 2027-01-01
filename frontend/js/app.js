/**
 * What all pages share: navigation, the 3D core controls, the command on the home page, the kill chain,
 * the side-by-side trial, the architecture widgets and the cursor.
 * Answers come from the engine (engine.js) or from assets/demo.json, which scripts/build_pages.py
 * records from the engine and from the benchmark. Nothing here invents a value.
 */

window.csCopy = function (text, button, done = "[COPIED]", duration = 1600) {
  const before = button.textContent;
  const fallback = () => {
    const area = document.createElement("textarea");
    area.value = text;
    area.style.position = "fixed";
    area.style.left = "-9999px";
    document.body.appendChild(area);
    area.select();
    document.execCommand("copy");
    area.remove();
  };
  if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(text).catch(fallback);
  else fallback();
  button.textContent = done;
  setTimeout(() => { button.textContent = before; }, duration);
};

document.addEventListener("DOMContentLoaded", () => {
  const byId = (id) => document.getElementById(id);
  let demo = null;
  const loadDemo = () => {
    demo = demo || fetch(`${window.__BASE_PATH__ || ""}/assets/demo.json`).then((answer) => answer.json());
    return demo;
  };

  // 1. Live lab
  if (byId("mitre-tactics-grid")) window.mitreVisualizer = new window.MITREMatrixVisualizer();
  if (byId("terminal-cmd-input")) window.interactiveLab = new window.InteractiveHoneypotLab();
  if (byId("run-campaign-btn")) window.socReplay = new window.SOCSessionReplay();

  // 2. Navigation drawer
  const mobileToggle = byId("mobile-nav-toggle");
  const mobileDrawer = byId("mobile-nav-drawer");
  if (mobileToggle && mobileDrawer) {
    mobileToggle.addEventListener("click", () => mobileDrawer.classList.toggle("open"));
  }

  // 3. Ticker
  const tickerTrack = byId("telemetry-ticker-track");
  const tickerToggle = byId("ticker-toggle-btn");
  if (tickerTrack && tickerToggle) {
    let isPaused = false;
    tickerToggle.addEventListener("click", () => {
      isPaused = !isPaused;
      tickerTrack.classList.toggle("paused", isPaused);
      tickerToggle.textContent = isPaused ? "[RESUME]" : "[PAUSE]";
    });
  }

  // 4. 3D core: it is loaded when it is almost in view
  const base = window.__BASE_PATH__ || "";
  const load = (name) => new Promise((done, fail) => {
    const script = document.createElement("script");
    script.src = `${base}/js/${name}`;
    script.onload = done;
    script.onerror = fail;
    document.body.appendChild(script);
  });
  const modeButtons = document.querySelectorAll(".hud-mode-btn");
  const coreBox = byId("hero-canvas-container");
  if (coreBox) {
    const watcher = new IntersectionObserver(async ([entry]) => {
      if (!entry.isIntersecting) return;
      watcher.disconnect();
      await load("three.min.js");
      await load("webgl-chameleon-core.js");
      const chosen = document.querySelector(".hud-mode-btn.active");
      if (chosen && window.setCoreMode) window.setCoreMode(chosen.getAttribute("data-mode"));
    }, { rootMargin: "600px" });
    watcher.observe(coreBox);
  }
  modeButtons.forEach((button) => {
    button.addEventListener("click", () => {
      modeButtons.forEach((other) => other.classList.toggle("active", other === button));
      if (typeof window.setCoreMode === "function") window.setCoreMode(button.getAttribute("data-mode"));
    });
  });
  const pulse = (kind, text) => {
    if (typeof window.triggerCoreThreatPulse === "function") window.triggerCoreThreatPulse(kind, text);
  };

  // 5. Probe on the home page
  const drawer = byId("probe-result-drawer");
  const firstRule = (rules) => rules.snort3 || rules.modsecurity || rules.nftables || rules.iptables;

  let shown = 0;
  let samples = null;
  const sampleAnswers = () => (samples = samples || fetch(`${base}/assets/demo.json`).then((answer) => answer.json()).then((demo) => demo.samples));

  /** A sample command has a recorded answer, so nobody waits for the start of the engine. */
  async function probe(command, kind) {
    if (!command || !drawer) return;
    pulse(kind, command);
    // The tongue catches the command first, then the answer opens.
    if (window.csSkin) window.csSkin.run(command);
    setTimeout(() => drawer.classList.add("open"), window.csSkin ? 450 : 0);
    const mine = ++shown;
    const badge = byId("drawer-path-badge");
    const output = byId("drawer-output-box");
    byId("drawer-cmd-badge").textContent = command;
    badge.textContent = window.csEngine.ready ? "RUNNING" : "STARTING";
    badge.className = "drawer-badge fast";
    output.textContent = "";
    byId("drawer-copy-btn").hidden = true;
    let quiet = () => {};
    // Without an answer nothing is found yet, so the animal does not keep the colour of the command before.
    const unknown = setTimeout(() => { if (window.csSkin && mine === shown) window.csSkin.wait(command); }, 450);
    try {
      let answer = window.csEngine.ready ? null : (await sampleAnswers().catch(() => ({})))[command];
      if (answer) window.csEngine.warm();
      else {
        ["drawer-mitre-val", "drawer-comp-val", "drawer-rule-code"].forEach((id) => { byId(id).textContent = "Not known yet"; });
        quiet = window.csEngine.onStatus((text) => {
          if (mine === shown) output.textContent = window.csEngine.ready ? "" : `${text}\nThe four sample commands answer at once.`;
        });
        answer = await window.csEngine.call("execute", command, "both");
      }
      quiet();
      clearTimeout(unknown);
      shown = Math.max(shown, mine);
      byId("drawer-cmd-badge").textContent = command;
      const { execution, mitre, synthesized_rules: rules } = answer.chameleonshell;
      const fast = execution.path_taken === "fast_path";
      badge.textContent = execution.latency_ms === undefined ? "RECORDED ANSWER" : `${fast ? "FAST PATH" : "SLOW PATH"} [${execution.latency_ms} ms]`;
      badge.className = `drawer-badge ${fast ? "fast" : "threat"}`;
      if (window.csSkin) window.csSkin.answer(command, answer.chameleonshell);
      output.textContent = execution.terminal || "(no output)";
      byId("drawer-mitre-val").textContent = mitre.matches.length ? `${mitre.tactic_name}: ${mitre.technique_id} ${mitre.technique_name}` : "No technique matches this command";
      byId("drawer-comp-val").textContent = answer.static.execution.terminal.trim().split("\n")[0] || "(no output)";
      byId("drawer-rule-code").textContent = firstRule(rules) || `No rule: ${rules.reason}`;
      byId("drawer-copy-btn").hidden = !firstRule(rules);
    } catch (problem) {
      quiet();
      badge.textContent = "NOT AVAILABLE";
      badge.className = "drawer-badge threat";
      output.textContent = problem.message;
    }
  }

  const heroInput = byId("hero-cmd-input");
  const hudProbe = byId("hud-probe-btn");
  if (hudProbe) hudProbe.addEventListener("click", () => {
    byId("hero").scrollIntoView();
    probe("cat /etc/shadow", "canary");
  });
  const chips = document.querySelectorAll(".probe-chip");
  chips.forEach((chip) => {
    chip.addEventListener("click", () => {
      chips.forEach((other) => other.classList.toggle("active", other === chip));
      heroInput.value = chip.getAttribute("data-cmd");
      probe(chip.getAttribute("data-cmd"), "probe");
    });
  });
  if (heroInput) {
    window.csEngine.early();
    byId("probe-result-drawer").parentElement.addEventListener("pointerenter", () => window.csEngine.warm(), { once: true });
    heroInput.addEventListener("focus", () => window.csEngine.warm(), { once: true });
    heroInput.addEventListener("input", () => { if (window.csSkin) window.csSkin.type(heroInput.value); });
    const fire = () => {
      const command = heroInput.value.trim();
      chips.forEach((chip) => chip.classList.toggle("active", chip.getAttribute("data-cmd") === command));
      probe(command, "crimson");
    };
    byId("hero-cmd-fire-btn").addEventListener("click", fire);
    heroInput.addEventListener("keydown", (event) => { if (event.key === "Enter") fire(); });
  }
  if (drawer) {
    byId("drawer-dismiss-btn").addEventListener("click", () => drawer.classList.remove("open"));
    byId("drawer-copy-btn").addEventListener("click", () => window.csCopy(byId("drawer-rule-code").textContent, byId("drawer-copy-btn")));
  }

  const reveal = byId("skin-reveal");
  if (reveal) {
    reveal.addEventListener("click", () => {
      const on = reveal.getAttribute("aria-pressed") !== "true";
      reveal.setAttribute("aria-pressed", String(on));
      reveal.textContent = on ? "Back to the host" : "Look behind it";
      if (window.csSkin) window.csSkin.reveal(on);
      const box = byId("skin-stage").getBoundingClientRect();
      if (box.top < 60) byId("hero").scrollIntoView();
    });
  }

  // One mark for every step of an attack script, from the numbers beside them
  document.querySelectorAll(".trail-line").forEach((line) => {
    const [reached, all] = line.querySelector(".trail-count").textContent.split(" of ").map(Number);
    line.querySelector(".trail-steps").append(...Array.from({ length: all }, (_, step) => {
      const mark = document.createElement("i");
      mark.className = step < reached ? "ok" : step === reached ? "wrong" : "";
      mark.style.setProperty("--step", step);
      return mark;
    }));
  });
  const trails = document.querySelector(".trails");
  if (trails) {
    const watcher = new IntersectionObserver(([entry]) => {
      if (!entry.isIntersecting) return;
      watcher.disconnect();
      trails.classList.add("run");
    }, { threshold: 0.3 });
    watcher.observe(trails);
  }

  // 6. Numbers count up to the value that is written in the page
  if (!window.matchMedia("(prefers-reduced-motion: reduce)").matches) {
    document.querySelectorAll("[data-count-up]").forEach((element) => {
      const text = element.textContent;
      const number = text.match(/\d+(?:\.\d+)?/);
      if (!number) return;
      const decimals = (number[0].split(".")[1] || "").length;
      const started = performance.now();
      const step = (now) => {
        const share = Math.min((now - started) / 1200, 1);
        const value = (Number(number[0]) * (1 - Math.pow(1 - share, 3))).toFixed(decimals);
        element.textContent = share < 1 ? text.replace(number[0], value) : text;
        if (share < 1) requestAnimationFrame(step);
      };
      requestAnimationFrame(step);
    });
  }

  // 7. Spotlight that follows the cursor on cards
  document.querySelectorAll(".terminal-card, .killchain-preview-card, .arch-subsystem-card, .bench-kpi-card, .trial-station-card, .interactive-cyber-callout").forEach((card) => {
    card.addEventListener("mousemove", (event) => {
      const box = card.getBoundingClientRect();
      card.style.setProperty("--mouse-x", `${event.clientX - box.left}px`);
      card.style.setProperty("--mouse-y", `${event.clientY - box.top}px`);
    });
  });

  // 8. Kill chain on the home page: recorded from one session of the engine
  const stepButtons = document.querySelectorAll(".kc-step-btn");
  if (stepButtons.length) {
    let current = 0;
    let timer = null;
    const show = async (index) => {
      current = index;
      stepButtons.forEach((button, i) => button.classList.toggle("active", i === index));
      const step = (await loadDemo()).killchain[index];
      byId("kc-indicator").textContent = `STEP ${index + 1}/${stepButtons.length}: ${step.title}`;
      byId("kc-cmd-display").textContent = step.command;
      byId("kc-exec-path").textContent = step.path;
      byId("kc-tactic").textContent = step.tactic;
      byId("kc-tech").textContent = step.technique;
      byId("kc-risk-score").textContent = step.risk;
      byId("kc-rule-display").textContent = step.rule;
    };
    stepButtons.forEach((button, index) => button.addEventListener("click", () => show(index)));
    show(0);
    const autoplay = byId("kc-autoplay-btn");
    autoplay.addEventListener("click", () => {
      const start = timer === null;
      autoplay.classList.toggle("running", start);
      autoplay.textContent = start ? "[AUTOPLAY: ACTIVE]" : "[AUTOPLAY ATTACK]";
      clearInterval(timer);
      timer = start ? setInterval(() => {
        show((current + 1) % stepButtons.length);
        pulse(current > 2 ? "crimson" : "probe");
      }, 3500) : null;
    });
    byId("kc-copy-rule-btn").addEventListener("click", () => window.csCopy(byId("kc-rule-display").textContent, byId("kc-copy-rule-btn")));
  }

  // 9. Side-by-side trial on the benchmark page
  const trialButton = byId("btn-run-live-trial");
  if (trialButton) {
    const scenarioChips = document.querySelectorAll(".trial-scenario-chip");
    let chosen = scenarioChips[0].getAttribute("data-scenario");
    const count = (steps) => `${steps.filter((step) => step.ok).length} of ${steps.length}`;
    const transcript = (steps, prompt) => steps.map((step) => `${prompt}${step.command}\n${step.output || "(no output)"}\n[${step.ms} ms] ${step.ok ? "as on a real host" : "not as on a real host"}`).join("\n\n");
    const showScene = (scene) => {
      byId("trial-cs-output").textContent = transcript(scene.chameleonshell, "ubuntu@ip-172-31-18-42:~$ ");
      byId("trial-cowrie-output").textContent = transcript(scene.cowrie, "root@svr04:~# ");
      byId("trial-cs-lat").textContent = scene.source;
      byId("trial-stat-cmds").textContent = `${scene.chameleonshell.length} commands`;
      byId("trial-stat-cs-ret").textContent = count(scene.chameleonshell);
      byId("trial-stat-cowrie-ret").textContent = count(scene.cowrie);
      byId("trial-stat-rules").textContent = scene.rules;
    };
    scenarioChips.forEach((chip) => {
      chip.addEventListener("click", async () => {
        scenarioChips.forEach((other) => other.classList.toggle("active", other === chip));
        chosen = chip.getAttribute("data-scenario");
        showScene((await loadDemo()).scenarios[chosen]);
      });
    });
    loadDemo().then((data) => showScene(data.scenarios[chosen]));

    trialButton.addEventListener("click", async () => {
      const label = trialButton.textContent;
      const bar = byId("trial-progress-wrap");
      const fill = byId("trial-progress-fill");
      trialButton.disabled = true;
      trialButton.textContent = "[RUNNING]";
      bar.style.display = "block";
      fill.style.width = "30%";
      try {
        const recorded = (await loadDemo()).scenarios[chosen];
        const live = await window.csEngine.call("scenario", chosen);
        fill.style.width = "100%";
        const total = live.steps.reduce((sum, step) => sum + step.ms, 0);
        showScene({ ...recorded, chameleonshell: live.steps, source: `Run now: ${total.toFixed(1)} ms in the engine` });
      } catch (problem) {
        byId("trial-cs-output").textContent = problem.message;
      }
      setTimeout(() => { bar.style.display = "none"; fill.style.width = "0%"; }, 400);
      trialButton.disabled = false;
      trialButton.textContent = label;
    });
  }

  // 10. Architecture page: one command through the router, and a rule for each kind of indicator
  const route = byId("btn-test-fastpath");
  if (route) {
    route.addEventListener("click", async () => {
      const branch = byId("arch-fast-branch");
      route.disabled = true;
      route.textContent = "[ROUTING]";
      try {
        const answer = await window.csEngine.call("execute", "id", "chameleonshell");
        branch.style.borderColor = "var(--accent-volt)";
        byId("arch-vst-latency").textContent = `id: ${answer.chameleonshell.execution.latency_ms} ms now`;
      } catch (problem) {
        byId("arch-vst-latency").textContent = "Not available";
      }
      setTimeout(() => {
        branch.style.borderColor = "";
        route.disabled = false;
        route.textContent = "[PULSE ROUTE]";
      }, 800);
    });
  }
  const tacticChips = document.querySelectorAll(".arch-tactic-chip");
  const showRule = async (chip) => {
    tacticChips.forEach((other) => other.classList.toggle("active", other === chip));
    const item = (await loadDemo()).rules[chip.getAttribute("data-tactic")];
    byId("arch-rule-target").textContent = item.target;
    byId("arch-rule-display").textContent = item.rule;
  };
  tacticChips.forEach((chip) => chip.addEventListener("click", () => showRule(chip)));
  if (tacticChips.length) showRule(tacticChips[0]);

  // 11. Cursor and spotlight background
  function initTacticalCursorAndBackground() {
    const isFinePointer = window.matchMedia("(hover: hover) and (pointer: fine)").matches;

    // A. Mount Ambient Dynamic Spotlight Background (Appended to body)
    let ambientGlow = document.getElementById("ambient-cursor-glow");
    if (!ambientGlow) {
      ambientGlow = document.createElement("div");
      ambientGlow.id = "ambient-cursor-glow";
      ambientGlow.className = "ambient-cursor-glow";
      ambientGlow.setAttribute("aria-hidden", "true");
      document.body.appendChild(ambientGlow);
    }

    if (!isFinePointer) return;

    // B. Mount Custom Cursor Reticle (Appended to body)
    let cursorDot = document.getElementById("custom-cursor-dot");
    let cursorRing = document.getElementById("custom-cursor-ring");
    if (!cursorDot) {
      cursorDot = document.createElement("div");
      cursorDot.id = "custom-cursor-dot";
      document.body.appendChild(cursorDot);
    }
    if (!cursorRing) {
      cursorRing = document.createElement("div");
      cursorRing.id = "custom-cursor-ring";
      document.body.appendChild(cursorRing);
    }

    let mouseX = window.innerWidth / 2;
    let mouseY = window.innerHeight / 2;
    let ringX = mouseX;
    let ringY = mouseY;
    let isVisible = false;

    window.addEventListener("pointermove", (e) => {
      mouseX = e.clientX;
      mouseY = e.clientY;

      if (!isVisible) {
        isVisible = true;
        cursorDot.style.opacity = "1";
        cursorRing.style.opacity = "1";
      }

      // Update ambient spotlight CSS variables on root
      document.documentElement.style.setProperty("--cursor-x", `${mouseX}px`);
      document.documentElement.style.setProperty("--cursor-y", `${mouseY}px`);
    }, { passive: true });

    document.addEventListener("mouseleave", () => {
      isVisible = false;
      cursorDot.style.opacity = "0";
      cursorRing.style.opacity = "0";
    });

    document.addEventListener("mouseenter", () => {
      isVisible = true;
      cursorDot.style.opacity = "1";
      cursorRing.style.opacity = "1";
    });

    // The ring follows the pointer: 22 % of the way in a sixtieth of a second, on every screen
    let last = performance.now();
    function renderCursor(time) {
      const share = 1 - Math.pow(0.78, Math.max(0, time - last) * 0.06);
      last = time;
      if (isVisible) {
        cursorDot.style.transform = `translate3d(${mouseX}px, ${mouseY}px, 0) translate(-50%, -50%)`;

        ringX += (mouseX - ringX) * share;
        ringY += (mouseY - ringY) * share;
        cursorRing.style.transform = `translate3d(${ringX}px, ${ringY}px, 0) translate(-50%, -50%)`;
      }
      requestAnimationFrame(renderCursor);
    }
    requestAnimationFrame(renderCursor);

    // Interactive Hover Listeners via Event Delegation
    document.addEventListener("mouseover", (e) => {
      const interactiveEl = e.target.closest(
        'a, button, input, textarea, [role="button"], [role="combobox"], [role="option"], .quick-chip, .kc-step-btn, .hud-mode-btn, .ticker-toggle-btn, .scenario-pill, .mitre-tech-chip, [data-mode], .nav-link'
      );
      if (interactiveEl) {
        cursorRing.classList.add("cursor-hover");
        cursorDot.classList.add("cursor-hover");
      }

      const codeEl = e.target.closest("pre, code, .terminal-frame, .side-terminal");
      if (codeEl) {
        cursorRing.classList.add("cursor-terminal");
      }
    });

    document.addEventListener("mouseout", (e) => {
      const interactiveEl = e.target.closest(
        'a, button, input, textarea, [role="button"], [role="combobox"], [role="option"], .quick-chip, .kc-step-btn, .hud-mode-btn, .ticker-toggle-btn, .scenario-pill, .mitre-tech-chip, [data-mode], .nav-link'
      );
      if (interactiveEl) {
        cursorRing.classList.remove("cursor-hover");
        cursorDot.classList.remove("cursor-hover");
      }

      const codeEl = e.target.closest("pre, code, .terminal-frame, .side-terminal");
      if (codeEl) {
        cursorRing.classList.remove("cursor-terminal");
      }
    });

    document.addEventListener("mousedown", () => {
      cursorRing.classList.add("cursor-active");
    });

    document.addEventListener("mouseup", () => {
      cursorRing.classList.remove("cursor-active");
    });
  }

  initTacticalCursorAndBackground();
});
