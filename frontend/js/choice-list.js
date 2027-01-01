/**
 * A list to choose one entry from, in the look of the lab instead of the browser's own control.
 * The page holds the markup: role="combobox" shows the choice, role="listbox" holds the entries.
 * The focus stays on the first one, and aria-activedescendant names the marked entry.
 * Scripts use it like a select: `value`, `text`, and the event "change" on the outer element.
 */
class ChoiceList {
  constructor(root) {
    this.root = root;
    this.field = root.querySelector('[role="combobox"]');
    this.shown = this.field.querySelector("span");
    this.list = root.querySelector('[role="listbox"]');
    this.options = [...this.list.querySelectorAll('[role="option"]')];
    this.options.forEach((option, i) => { option.id = `${this.list.id}-${i}`; });
    this.chosen = Math.max(0, this.options.findIndex((option) => option.getAttribute("aria-selected") === "true"));
    this.marked = this.chosen;
    this.typed = "";
    this.typedAt = 0;
    this.show();

    this.field.addEventListener("click", () => (this.isOpen ? this.close() : this.open()));
    this.field.addEventListener("keydown", (event) => this.key(event));
    this.field.addEventListener("blur", () => this.close());
    this.list.addEventListener("mousedown", (event) => event.preventDefault()); // the field keeps the focus
    this.list.addEventListener("mousemove", (event) => this.mark(this.options.indexOf(event.target.closest('[role="option"]')), false));
    this.list.addEventListener("click", (event) => this.choose(this.options.indexOf(event.target.closest('[role="option"]'))));
    document.addEventListener("pointerdown", (event) => { if (!root.contains(event.target)) this.close(); });
  }

  get value() { return this.options[this.chosen].dataset.value; }
  get text() { return this.options[this.chosen].textContent; }
  get isOpen() { return !this.list.hidden; }

  show() {
    this.shown.textContent = this.text;
    this.options.forEach((option, i) => option.setAttribute("aria-selected", String(i === this.chosen)));
  }

  open() {
    if (this.isOpen) return;
    this.list.hidden = false;
    this.list.style.maxHeight = "";
    // Upwards if there is more room, but never below the sticky header.
    const box = this.field.getBoundingClientRect();
    const above = box.top - (document.querySelector(".site-header")?.offsetHeight ?? 0);
    const below = window.innerHeight - box.bottom;
    const isUp = below < this.list.offsetHeight + 12 && above > below;
    this.root.classList.toggle("opens-up", isUp);
    this.list.style.maxHeight = `${Math.max(140, (isUp ? above : below) - 12)}px`;
    this.field.setAttribute("aria-expanded", "true");
    this.field.focus({ preventScroll: true });
    this.mark(this.chosen);
  }

  close() {
    if (!this.isOpen) return;
    this.list.hidden = true;
    this.field.setAttribute("aria-expanded", "false");
    this.field.removeAttribute("aria-activedescendant");
  }

  mark(index, scroll = true) {
    if (index < 0) return;
    this.options[this.marked].classList.remove("marked");
    this.marked = Math.min(index, this.options.length - 1);
    const option = this.options[this.marked];
    option.classList.add("marked");
    this.field.setAttribute("aria-activedescendant", option.id);
    if (!scroll) return;
    if (option.offsetTop < this.list.scrollTop) this.list.scrollTop = option.offsetTop;
    const end = option.offsetTop + option.offsetHeight - this.list.clientHeight;
    if (end > this.list.scrollTop) this.list.scrollTop = end;
  }

  choose(index) {
    if (index < 0) return;
    this.close();
    if (index === this.chosen) return;
    this.chosen = index;
    this.show();
    this.root.dispatchEvent(new Event("change", { bubbles: true }));
  }

  key(event) {
    if (event.ctrlKey || event.metaKey) return;
    const isTyping = Date.now() - this.typedAt < 700;
    const last = this.options.length - 1;
    const steps = { ArrowDown: this.marked + 1, ArrowUp: Math.max(0, this.marked - 1), Home: 0, End: last, PageDown: last, PageUp: 0 };
    if (event.key.length === 1 && (event.key !== " " || isTyping)) {
      this.open();
      this.search(event.key.toLowerCase(), isTyping);
    } else if (event.key === "Tab") {
      if (this.isOpen) this.choose(this.marked);
      return;
    } else if (event.key === "Escape") {
      if (!this.isOpen) return;
      this.close();
    } else if (event.key === "Enter" || event.key === " " || (event.altKey && event.key === "ArrowUp")) {
      if (this.isOpen) this.choose(this.marked);
      else this.open();
    } else if (event.key in steps) {
      if (this.isOpen) this.mark(steps[event.key]);
      else this.open();
    } else return;
    event.preventDefault();
    event.stopPropagation();
  }

  // Typed letters lead to the next entry that begins like them: "b" or "campaign b" finds "Campaign Bravo".
  search(letter, goesOn) {
    this.typed = goesOn ? this.typed + letter : letter;
    this.typedAt = Date.now();
    const texts = this.options.map((option) => option.textContent.toLowerCase());
    const first = `${texts[0].split(" ")[0]} `;
    const names = texts.every((text) => text.startsWith(first)) ? texts.map((text) => text.slice(first.length)) : texts;
    const from = this.typed.length === 1 ? this.marked + 1 : this.marked;
    const order = texts.map((_, i) => (from + i) % texts.length);
    const find = (list) => order.find((i) => list[i].startsWith(this.typed));
    this.mark(find(names) ?? find(texts) ?? -1);
  }
}

window.ChoiceList = ChoiceList;
