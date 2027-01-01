/**
 * Runs a scripted campaign in a session of its own and plays its recording (asciicast v2).
 */
class SOCSessionReplay {
  constructor() {
    this.list = new window.ChoiceList(document.getElementById("campaign-select-list"));
    this.runButton = document.getElementById("run-campaign-btn");
    this.status = document.getElementById("campaign-run-status");
    this.screen = document.getElementById("replay-terminal-display");
    this.playButton = document.getElementById("replay-play-btn");
    this.progress = document.getElementById("replay-progress-fill");
    this.events = [];
    this.loaded = "";
    this.frame = 0;
    this.playing = false;
    this.timer = null;

    this.runButton.addEventListener("click", () => this.runCampaign());
    this.playButton.addEventListener("click", () => (this.playing ? this.pause() : this.play()));
    this.list.root.addEventListener("change", () => this.stop());
  }

  say(text, colour) {
    this.status.textContent = text;
    this.status.style.color = `var(--accent-${colour})`;
  }

  async runCampaign() {
    this.runButton.disabled = true;
    this.say(`[RUNNING] ${this.list.text}`, "volt");
    try {
      const result = await window.csEngine.call("run_campaign", this.list.value);
      const tactics = Object.values(result.tactics_distribution).filter((count) => count > 0).length;
      this.say(`[COMPLETE] ${result.total_steps} commands, risk ${result.final_risk_score.toFixed(1)} of 100, ${tactics} tactics`, "emerald");
      if (window.mitreVisualizer) {
        const last = result.events[result.events.length - 1].mitre;
        const matches = result.events.flatMap((event) => event.mitre.matches);
        window.mitreVisualizer.updateTelemetry({ ...last, matches }, window.mitreVisualizer.rules);
      }
    } catch (problem) {
      this.say(`[STOPPED] ${problem.message}`, "crimson");
    }
    this.runButton.disabled = false;
  }

  stop() {
    this.pause();
    this.events = [];
    this.frame = 0;
    this.progress.style.width = "0%";
    this.playButton.textContent = "[PLAY REPLAY]";
  }

  async play() {
    const key = this.list.value;
    if (this.loaded !== key || !this.events.length) {
      this.playButton.disabled = true;
      this.screen.textContent = "Recording the session...";
      try {
        this.events = (await window.csEngine.call("replay", key)).events.filter((event) => event[1] === "o");
        this.loaded = key;
        this.frame = 0;
      } catch (problem) {
        this.screen.textContent = `The recording is not available: ${problem.message}`;
      }
      this.playButton.disabled = false;
      if (!this.events.length) return;
    }
    if (this.frame === 0 || this.frame >= this.events.length) {
      this.frame = 0;
      this.screen.textContent = "";
    }
    this.playing = true;
    this.playButton.textContent = "[PAUSE REPLAY]";
    this.step();
  }

  pause() {
    this.playing = false;
    clearTimeout(this.timer);
    this.playButton.textContent = "[RESUME REPLAY]";
  }

  step() {
    if (!this.playing) return;
    if (this.frame >= this.events.length) {
      this.playing = false;
      this.playButton.textContent = "[REPLAY AGAIN]";
      return;
    }
    const event = this.events[this.frame];
    this.screen.textContent += event[2].replace(/\r/g, "").replace(/\u001b\[[0-9;?]*[A-Za-z]/g, "");
    this.screen.scrollTop = this.screen.scrollHeight;
    this.frame += 1;
    this.progress.style.width = `${(this.frame / this.events.length) * 100}%`;
    const next = this.events[this.frame];
    // Real pauses, but never longer than a second, so that a long campaign stays watchable.
    this.timer = setTimeout(() => this.step(), next ? Math.min(Math.max((next[0] - event[0]) * 1000, 15), 1000) : 0);
  }
}

window.SOCSessionReplay = SOCSessionReplay;
