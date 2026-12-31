/**
 * The skin (WebGL 2, no library): a chameleon made of terminal characters in front of a recorded session.
 *
 * It takes the text that is typed. Its colour shows what the engine made of the command. The lens under
 * the pointer shows the notes of the engine instead of the host that an intruder sees.
 * The animal is a set of balls along a few lines (SHAPES). Everything else happens in one shader.
 *
 * window.csSkin: type(text), run(text), wait(text), answer(command, result), reveal(on)
 */
(function () {
  const canvas = document.getElementById("skin-canvas");
  if (!canvas) return;
  const hero = canvas.parentElement;
  const stage = document.getElementById("skin-stage");
  const input = document.getElementById("hero-cmd-input");

  // The wall and the notes are recorded from the engine (assets/demo.json).
  const loaded = fetch(`${window.__BASE_PATH__ || ""}/assets/demo.json`).then((answer) => answer.json());

  // ---------------------------------------------------------------- the animal

  /** Its own space, in units: 1000 wide, 640 high, looking to the left. */
  const WIDTH = 1000, HEIGHT = 640;
  const MOUTH = [128, 322];
  const EYE = [246, 262];
  /** points: x, y, radius. along: 0 is the nose, 1 the tip of the tail. flat: thickness, base: how far in front */
  const SHAPES = [
    { points: [[60, 556, 13], [260, 530, 17], [520, 520, 19], [800, 492, 22], [1010, 446, 25]], along: [2, 2], base: -8 },
    { points: [[610, 519, 11], [700, 560, 8], [768, 612, 5]], along: [2, 2], base: -12 },
    { points: [[470, 372, 25], [505, 440, 18], [478, 492, 14], [452, 517, 13]], along: [0.36, 0.4], base: -46 },
    { points: [[640, 372, 28], [610, 440, 19], [640, 488, 14], [622, 512, 13]], along: [0.52, 0.56], base: -46 },
    { points: spiral([770, 352], [850, 330], [858, 426], 94, 2.15, 30, 6), along: [0.62, 1], base: 0 },
    { points: [[352, 318, 74], [410, 300, 98], [480, 286, 118], [560, 288, 122], [640, 304, 108], [710, 326, 74], [772, 352, 34]], along: [0.2, 0.62], flat: 0.62, base: 4 },
    { points: [[150, 318, 20], [186, 308, 36], [232, 300, 54], [290, 302, 66], [346, 306, 72]], along: [0, 0.2], flat: 0.72, base: 14 },
    { points: [[250, 262, 44], [300, 226, 44], [346, 188, 30], [384, 152, 9]], along: [0.05, 0.16], flat: 0.7, base: 12 },
    { points: [[210, 340, 26], [270, 352, 34], [330, 356, 42]], along: [0.03, 0.18], flat: 0.7, base: 8 },
    { points: [[418, 372, 38], [372, 432, 23], [398, 492, 17], [420, 516, 15]], along: [0.3, 0.36], base: 34 },
    { points: [[398, 500, 13], [384, 528, 11], [398, 548, 8]], along: [0.35, 0.36], base: 44 },
    { points: [[414, 502, 13], [440, 526, 11], [434, 548, 8]], along: [0.35, 0.36], base: 44 },
    { points: [[688, 372, 42], [742, 430, 25], [716, 480, 18], [694, 502, 15]], along: [0.5, 0.58], base: 34 },
    { points: [[704, 488, 13], [718, 512, 11], [708, 534, 8]], along: [0.56, 0.58], base: 44 },
    { points: [[692, 490, 13], [668, 514, 11], [676, 536, 8]], along: [0.56, 0.58], base: 44 },
  ];

  /** The tail: over two points into a spiral that winds inwards. */
  function spiral(from, over, centre, radius, turns, thick, thin) {
    const points = [[...from, 38], [...over, thick]];
    const steps = 46;
    for (let i = 0; i <= steps; i++) {
      const share = i / steps;
      const angle = -0.95 + share * turns * Math.PI * 2;
      const r = radius * Math.pow(1 - share, 0.72) + 7;
      points.push([centre[0] + Math.cos(angle) * r, centre[1] + Math.sin(angle) * r, thick + (thin - thick) * Math.pow(share, 0.8)]);
    }
    return points;
  }

  /**
   * Catmull-Rom through the points: x, y, radius and the way from the start. Thick parts need fewer balls
   * for a smooth edge.
   */
  function smooth(points) {
    const path = [];
    let way = 0;
    for (let i = 0; i < points.length - 1; i++) {
      const [a, b, c, d] = [points[Math.max(0, i - 1)], points[i], points[i + 1], points[Math.min(points.length - 1, i + 2)]];
      const length = Math.hypot(c[0] - b[0], c[1] - b[1]);
      const count = Math.max(1, Math.round(length / Math.sqrt(0.7 * Math.min(b[2], c[2]))));
      for (let n = 0; n < count; n++) {
        const t = n / count;
        const [x, y, r] = [0, 1, 2].map((k) => 0.5 * (2 * b[k] + (c[k] - a[k]) * t + (2 * a[k] - 5 * b[k] + 4 * c[k] - d[k]) * t * t + (3 * b[k] - a[k] - 3 * c[k] + d[k]) * t * t * t));
        path.push([x, y, r, way + length * t]);
      }
      way += length;
    }
    path.push([...points[points.length - 1], way]);
    return path;
  }

  /** Two pictures of the animal: normal, cover and place along the body; height and branch. */
  function sculpt(scale) {
    const w = Math.round(WIDTH * scale), h = Math.round(HEIGHT * scale);
    const height = new Float32Array(w * h).fill(-30 * scale), cover = new Float32Array(w * h), along = new Float32Array(w * h), branch = new Uint8Array(w * h);
    for (const { points, along: [first, last], flat = 1, base } of SHAPES) {
      const path = smooth(points);
      const wood = first > 1, whole = path[path.length - 1][3];
      for (const [px, py, pr, way] of path) {
        const x = px * scale, y = py * scale, r = Math.max(1, pr * scale), front = base * scale;
        const place = wood ? 0 : first + ((last - first) * way) / whole;
        for (let j = Math.max(0, Math.floor(y - r)); j <= Math.min(h - 1, Math.ceil(y + r)); j++) {
          const reach = Math.sqrt(Math.max(0, r * r - (j - y) * (j - y)));
          for (let i = Math.max(0, Math.ceil(x - reach)), end = Math.min(w - 1, Math.floor(x + reach)); i <= end; i++) {
            const n = j * w + i, square = (i - x) * (i - x) + (j - y) * (j - y);
            if (cover[n] < 1) cover[n] = Math.max(cover[n], Math.min(1, r - Math.sqrt(square)));
            const z = front + Math.sqrt(Math.max(0, r * r - square)) * flat;
            if (z > height[n]) {
              height[n] = z;
              along[n] = place;
              branch[n] = wood ? 1 : 0;
            }
          }
        }
      }
    }
    let field = height;
    for (let n = 0; n < 3; n++) field = blur(field, w, h, Math.max(1, Math.round(2.2 * scale)));
    const near = blur(along, w, h, 2);
    const one = new Uint8ClampedArray(w * h * 4), two = new Uint8ClampedArray(w * h * 4);
    for (let j = 0, n = 0; j < h; j++) {
      const up = j ? -w : 0, down = j < h - 1 ? w : 0;
      for (let i = 0; i < w; i++, n++) {
        const dx = (field[i ? n - 1 : n] - field[i < w - 1 ? n + 1 : n]) / 2, dy = (field[n + up] - field[n + down]) / 2;
        const size = Math.sqrt(dx * dx + dy * dy + 1);
        one[n * 4] = 127.5 + (127.5 * dx) / size;
        one[n * 4 + 1] = 127.5 + (127.5 * dy) / size;
        one[n * 4 + 2] = cover[n] * 255;
        one[n * 4 + 3] = cover[n] ? (along[n] || near[n]) * 255 : 0;
        two[n * 4] = (field[n] / scale + 60) * 1.15;
        two[n * 4 + 1] = branch[n] * 255;
        two[n * 4 + 3] = 255;
      }
    }
    return { w, h, one: new Uint8Array(one.buffer), two: new Uint8Array(two.buffer) };
  }

  function blur(values, w, h, r) {
    const half = new Float32Array(values.length), out = new Float32Array(values.length);
    for (let j = 0; j < h; j++) for (let i = 0, sum = 0, n = 0; i < w + r; i++) {
      if (i < w) { sum += values[j * w + i]; n++; }
      if (i > 2 * r) { sum -= values[j * w + i - 2 * r - 1]; n--; }
      if (i >= r) half[j * w + i - r] = sum / n;
    }
    for (let i = 0; i < w; i++) for (let j = 0, sum = 0, n = 0; j < h + r; j++) {
      if (j < h) { sum += half[j * w + i]; n++; }
      if (j > 2 * r) { sum -= half[(j - 2 * r - 1) * w + i]; n--; }
      if (j >= r) out[(j - r) * w + i] = sum / n;
    }
    return out;
  }

  // ---------------------------------------------------------------- the picture

  const VERTEX = `#version 300 es
in vec2 corner;
void main() { gl_Position = vec4(corner, 0.0, 1.0); }`;

  const FRAGMENT = `#version 300 es
precision highp float;
uniform vec2 size, cell, grid, origin, eyeTurn, lens, prey;
uniform float ratio, unit, now, wave, lensSize, tongue, blink, sway;
uniform vec3 colour, before, pointer;
uniform sampler2D shape, relief, glyphs, wall, skin, skinBefore, truth;
out vec4 result;

const vec2 MODEL = vec2(${WIDTH}.0, ${HEIGHT}.0);
const vec2 EYE = vec2(${EYE.join(".0, ")}.0), MOUTH = vec2(${MOUTH.join(".0, ")}.0);

float hash(vec2 p) { return fract(sin(dot(p, vec2(12.9898, 78.233))) * 43758.5453); }
float noise(vec2 p) {
  vec2 i = floor(p), f = fract(p);
  f = f * f * (3.0 - 2.0 * f);
  return mix(mix(hash(i), hash(i + vec2(1, 0)), f.x), mix(hash(i + vec2(0, 1)), hash(i + vec2(1, 1)), f.x), f.y);
}
// How much ink the character at this place has
float ink(sampler2D text, vec2 p) {
  vec2 c = floor(p / cell);
  if (c.x < 0.0 || c.y < 0.0 || c.x >= grid.x || c.y >= grid.y) return 0.0;
  float code = floor(texelFetch(text, ivec2(c), 0).r * 255.0 + 0.5);
  vec2 inside = clamp(fract(p / cell), 0.01, 0.99);
  return texture(glyphs, (vec2(mod(code, 16.0), floor(code / 16.0)) + inside) / 16.0).r;
}
float line(vec2 p, vec2 a, vec2 b) {
  vec2 d = b - a;
  return length(p - a - d * clamp(dot(p - a, d) / max(dot(d, d), 0.001), 0.0, 1.0));
}

void main() {
  vec2 p = vec2(gl_FragCoord.x, size.y - gl_FragCoord.y);
  // The lens bends what is near its edge.
  vec2 off = p - lens;
  float far = length(off) / max(lensSize, 1.0);
  float inside = lensSize > 1.0 ? 1.0 - smoothstep(1.0 - 2.0 * ratio / lensSize, 1.0, far) : 0.0;
  vec2 q = p - off * inside * 0.16 * pow(min(far, 1.0), 9.0);

  vec2 m = (q - origin) / unit;
  m.y += sin(now * 1.1) * 1.4 + sway * (560.0 - m.y) * 0.004;
  m.x += sway * (540.0 - m.y) * 0.03;
  vec2 uv = m / MODEL;
  bool on = uv.x > 0.0 && uv.y > 0.0 && uv.x < 1.0 && uv.y < 1.0;
  vec4 s = on ? texture(shape, uv) : vec4(0.5, 0.5, 0.0, 0.0);
  vec4 z = on ? texture(relief, uv) : vec4(0.0);
  float cover = smoothstep(0.35, 0.9, s.z), branch = z.g;
  vec3 n = vec3(s.xy * 2.0 - 1.0, 0.0);
  n.z = sqrt(max(0.0, 1.0 - dot(n.xy, n.xy)));

  // The wall: a recorded session, dark behind the title, with the shadow of the animal on it
  float shade = 0.0;
  for (int i = 0; i < 6; i++) {
    vec2 o = vec2(16.0 + float(i) * 9.0, 20.0 + float(i) * 11.0);
    vec2 t = (m - o) / MODEL;
    if (t.x > 0.0 && t.y > 0.0 && t.x < 1.0 && t.y < 1.0) shade += texture(shape, t).z / 6.0;
  }
  float glow = exp(-dot((m - vec2(440.0, 300.0)) / vec2(560.0, 380.0), (m - vec2(440.0, 300.0)) / vec2(560.0, 380.0)) * 1.3);
  vec3 c = vec3(0.027, 0.031, 0.039) + colour * glow * 0.15 * (1.0 - shade * 0.85);
  vec3 dim = mix(vec3(0.30, 0.35, 0.40), colour, 0.28);
  c += dim * ink(wall, q) * (0.22 + 0.80 * glow) * (1.0 - shade * 0.75);

  // The skin: the text lies on the body, so it is wider where the body comes towards us.
  vec2 place = q + n.xy * unit * 30.0 * cover;
  float reach = distance(m, MOUTH) + noise(m * 0.03) * 60.0;
  float turned = smoothstep(wave - 26.0, wave - 40.0, reach);
  float front = exp(-pow((reach - wave + 24.0) / 26.0, 2.0));
  vec3 base = mix(before, colour, turned);
  float along = s.w;
  float bands = smoothstep(0.35, 0.75, sin(along * 46.0 + noise(m * 0.018) * 5.0) * 0.5 + 0.5);
  float spots = smoothstep(0.62, 0.72, noise(m * 0.075));
  float stripe = smoothstep(16.0, 6.0, abs(m.y - 292.0 - (m.x - 420.0) * 0.12)) * smoothstep(360.0, 420.0, m.x) * smoothstep(720.0, 640.0, m.x);
  vec3 second = clamp(base.gbr * 0.55 + base * 0.35, 0.0, 1.0);
  vec3 body = mix(base, second, bands * 0.62);
  body = mix(body, vec3(1.0) * 0.7 + base * 0.4, max(spots * 0.45, stripe * 0.7));
  body = mix(body, vec3(0.42, 0.36, 0.30), branch);
  // Skin like small scales
  vec2 grain = vec2(noise(m * 0.34), noise(m * 0.34 + 40.0)) - 0.5;
  vec3 bumpy = normalize(n + vec3(grain * (0.55 - 0.2 * branch), 0.0));
  vec3 light = normalize(vec3(pointer.xy, 0.85));
  float lit = max(dot(bumpy, light), 0.0);
  float shine = pow(max(dot(bumpy, normalize(light + vec3(0.0, 0.0, 1.0))), 0.0), 26.0) * (1.0 - branch * 0.8);
  float rim = pow(1.0 - n.z, 2.4) * smoothstep(0.5, -0.6, n.y);
  float deep = smoothstep(0.05, 0.5, z.r);
  float letters = mix(ink(skinBefore, place), ink(skin, place), turned);
  letters = mix(letters, ink(wall, place), branch);
  vec3 fur = body * (0.08 + 0.46 * lit * lit) * (0.45 + 0.55 * deep);
  fur += (body * 0.9 + 0.1) * letters * (0.42 + 1.45 * lit) * (0.55 + 0.45 * deep);
  fur += mix(body, vec3(1.0), 0.4) * (rim * 0.55 + shine * 0.5) * (0.4 + 0.6 * letters);
  fur += mix(colour, vec3(1.0), 0.5) * front * (0.25 + 1.3 * letters) * (1.0 - branch);

  // Mouth and eye. The eye is a turret that turns by itself.
  float lip = 330.0 + 7.0 * sin((m.x - 128.0) * 0.021);
  fur *= 1.0 - 0.75 * smoothstep(3.2, 1.0, abs(m.y - lip)) * smoothstep(300.0, 270.0, m.x) * (1.0 - branch);
  vec2 e = m - EYE;
  float er = length(e);
  if (er < 47.0) {
    vec2 look = eyeTurn * 17.0;
    vec3 en = normalize(vec3(e / 47.0, 0.35 + 1.0 - er / 47.0));
    float el = max(dot(en, light), 0.0);
    float pr = length(e - look);
    vec3 cone = mix(body, vec3(1.0), 0.12) * (0.10 + 0.75 * el) * (0.72 + 0.28 * sin(pr * 1.05));
    cone = mix(cone, vec3(1.0, 0.78, 0.30) * (0.5 + 0.7 * el), smoothstep(17.0, 15.0, pr) * blink);
    cone = mix(cone, vec3(0.01), smoothstep(10.5, 9.0, pr) * blink);
    cone += vec3(1.0) * smoothstep(3.6, 2.0, length(e - look * 1.05 + vec2(4.0, 4.5))) * blink;
    fur = mix(fur, cone, smoothstep(47.0, 43.0, er));
    fur *= 1.0 - 0.6 * smoothstep(3.0, 0.0, abs(er - 45.0));
  }
  c = mix(c, fur, cover);

  // The tongue
  vec2 mouth = origin + MOUTH * unit;
  if (tongue > 0.001) {
    vec2 tip = mix(mouth, prey, tongue);
    float d = line(q, mouth, tip) / ratio, bulb = distance(q, tip) / ratio;
    float t = max(smoothstep(4.5, 3.0, d), smoothstep(11.0, 9.0, bulb));
    vec3 pink = vec3(1.0, 0.42, 0.50) * (0.75 + 0.4 * smoothstep(4.0, 0.0, min(d, bulb * 0.4)));
    c = mix(c, pink, t);
    c += vec3(1.0, 0.3, 0.4) * exp(-min(d, bulb) * 0.14) * 0.12;
  }

  // Behind the lens there is no host: only what the engine wrote down, and lines of equal height
  if (inside > 0.0) {
    vec3 b = vec3(0.012, 0.05, 0.062);
    b += mix(vec3(0.0, 0.75, 0.85), vec3(0.72, 0.98, 1.0), cover * (1.0 - branch)) * ink(truth, q) * mix(1.1, 0.16 + 0.95 * smoothstep(0.35, 0.8, glow), smoothstep(300.0, 700.0, lensSize / ratio));
    float level = z.r * 13.0;
    float ringed = 1.0 - smoothstep(0.0, 1.6, abs(fract(level) - 0.5) / max(fwidth(level), 0.001));
    b = mix(b, b * 0.55 + vec3(0.83, 1.0, 0.0) * 0.10, cover * (1.0 - branch));
    b += vec3(0.83, 1.0, 0.0) * ringed * cover * 0.26;
    b += vec3(0.0, 0.9, 1.0) * smoothstep(0.90, 1.0, far) * 0.35;
    c = mix(c, b, inside);
  }
  c += vec3(0.0, 0.9, 1.0) * smoothstep(2.4, 0.4, abs(length(off) - lensSize) / ratio) * step(1.0, lensSize) * 0.9;
  result = vec4(c + (hash(p) - 0.5) / 200.0, 1.0);
}`;

  const gl = canvas.getContext("webgl2", { alpha: false, antialias: false, powerPreference: "high-performance" });
  if (!gl) { hero.classList.add("no-skin"); return; }

  function shader(type, source) {
    const made = gl.createShader(type);
    gl.shaderSource(made, source);
    gl.compileShader(made);
    return made;
  }
  const program = gl.createProgram();
  const parts = [shader(gl.VERTEX_SHADER, VERTEX), shader(gl.FRAGMENT_SHADER, FRAGMENT)];
  parts.forEach((part) => gl.attachShader(program, part));
  gl.linkProgram(program);
  const animal = sculpt(0.8); // while the browser builds the shader, asking for the result would wait
  if (!gl.getProgramParameter(program, gl.LINK_STATUS)) {
    hero.classList.add("no-skin");
    console.warn(gl.getShaderInfoLog(parts[1]) || gl.getProgramInfoLog(program));
    return;
  }
  gl.useProgram(program);
  const spot = (name) => gl.getUniformLocation(program, name);
  const at = Object.fromEntries(["size", "cell", "grid", "origin", "eyeTurn", "lens", "prey", "ratio", "unit", "now", "wave", "lensSize", "tongue", "blink", "sway", "colour", "before", "pointer"].map((name) => [name, spot(name)]));
  gl.bindBuffer(gl.ARRAY_BUFFER, gl.createBuffer());
  gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([-1, -1, 3, -1, -1, 3]), gl.STATIC_DRAW);
  gl.enableVertexAttribArray(gl.getAttribLocation(program, "corner"));
  gl.vertexAttribPointer(gl.getAttribLocation(program, "corner"), 2, gl.FLOAT, false, 0, 0);
  gl.pixelStorei(gl.UNPACK_ALIGNMENT, 1);

  const TEXTURES = ["shape", "relief", "glyphs", "wall", "skin", "skinBefore", "truth"];
  const textures = Object.fromEntries(TEXTURES.map((name, unit) => {
    const texture = gl.createTexture();
    const filter = unit < 3 ? gl.LINEAR : gl.NEAREST;
    gl.activeTexture(gl.TEXTURE0 + unit);
    gl.bindTexture(gl.TEXTURE_2D, texture);
    for (const [key, value] of [[gl.TEXTURE_MIN_FILTER, filter], [gl.TEXTURE_MAG_FILTER, filter], [gl.TEXTURE_WRAP_S, gl.CLAMP_TO_EDGE], [gl.TEXTURE_WRAP_T, gl.CLAMP_TO_EDGE]]) gl.texParameteri(gl.TEXTURE_2D, key, value);
    gl.uniform1i(spot(name), unit);
    return [name, unit];
  }));

  for (const [name, pixels] of [["shape", animal.one], ["relief", animal.two]]) {
    gl.activeTexture(gl.TEXTURE0 + textures[name]);
    gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGBA, animal.w, animal.h, 0, gl.RGBA, gl.UNSIGNED_BYTE, pixels);
  }

  // Without a graphics card the processor draws. Then there is a new picture only when something changed.
  const names = gl.getExtension("WEBGL_debug_renderer_info");
  let calm = matchMedia("(prefers-reduced-motion: reduce)").matches || /swiftshader|llvmpipe|basic render|software/i.test(names ? gl.getParameter(names.UNMASKED_RENDERER_WEBGL) : "");

  // ---------------------------------------------------------------- text

  const plain = (text) => text.replace(/[^\x20-\x7e\n]/g, " ");
  let cell = [8, 17], grid = [1, 1], ratio = 1;
  const texts = { wall: "", skin: "", skinBefore: "", truth: "" };

  function letters() {
    const [w, h] = cell;
    const sheet = document.createElement("canvas");
    sheet.width = w * 16;
    sheet.height = h * 16;
    const pen = sheet.getContext("2d");
    pen.fillStyle = "#000";
    pen.fillRect(0, 0, sheet.width, sheet.height);
    pen.fillStyle = "#fff";
    pen.font = `600 ${Math.round(h * 0.79)}px "JetBrains Mono", monospace`;
    pen.textBaseline = "middle";
    pen.textAlign = "center";
    for (let code = 33; code < 127; code++) pen.fillText(String.fromCharCode(code), ((code % 16) + 0.5) * w, (Math.floor(code / 16) + 0.52) * h);
    gl.activeTexture(gl.TEXTURE0 + textures.glyphs);
    gl.texImage2D(gl.TEXTURE_2D, 0, gl.R8, sheet.width, sheet.height, 0, gl.RED, gl.UNSIGNED_BYTE, new Uint8Array(pen.getImageData(0, 0, sheet.width, sheet.height).data.filter((_, i) => i % 4 === 0)));
  }

  function put(name, lines) {
    const [columns, rows] = grid;
    const codes = new Uint8Array(columns * rows).fill(32);
    lines.slice(0, rows).forEach((line, row) => { for (let i = 0; i < Math.min(line.length, columns); i++) codes[row * columns + i] = line.charCodeAt(i); });
    gl.activeTexture(gl.TEXTURE0 + textures[name]);
    gl.texImage2D(gl.TEXTURE_2D, 0, gl.R8, columns, rows, 0, gl.RED, gl.UNSIGNED_BYTE, codes);
  }

  /** One text again and again, every line begins a little further on. */
  function tile(text) {
    const [columns, rows] = grid;
    const unit = `${plain(text).replace(/\s+/g, " ").trim() || "chameleonshell"}  `;
    const long = unit.repeat(Math.ceil((columns + unit.length) / unit.length));
    return Array.from({ length: rows }, (_, row) => long.slice((row * 5) % unit.length).slice(0, columns));
  }

  /** The session like in a terminal, newest line at the bottom, in one or two columns */
  function session(text) {
    const [columns, rows] = grid;
    const wide = columns > 110 ? 2 : 1;
    const width = Math.floor(columns / wide) - 2;
    const lines = plain(text).split("\n").flatMap((line) => line.match(new RegExp(`.{1,${width}}`, "g")) || [""]);
    while (lines.length && lines.length < rows * wide) lines.unshift(...lines.slice(-(rows * wide - lines.length)));
    const last = lines.slice(-rows * wide);
    return Array.from({ length: rows }, (_, row) => Array.from({ length: wide }, (_, n) => (last[n * rows + row] || "").padEnd(width + 2)).join(""));
  }

  const write = {
    wall: () => put("wall", session(texts.wall)),
    skin: () => put("skin", tile(texts.skin || texts.wall)),
    skinBefore: () => put("skinBefore", tile(texts.skinBefore || texts.wall)),
    truth: () => put("truth", session(texts.truth)),
  };

  // ---------------------------------------------------------------- what happens

  const COLOURS = { rest: [0.83, 1, 0.05], none: [0.05, 1, 0.62], technique: [0.1, 0.86, 1], rule: [1, 0.24, 0.36], slow: [1, 0.72, 0.05] };
  const state = {
    colour: COLOURS.rest, before: COLOURS.rest, wave: 2000, tongue: 0, prey: [0, 0], caught: -9, waiting: null,
    lens: [0, 0], lensSize: 0, wanted: 0, open: false, eye: [-0.6, 0.3], goal: [-0.6, 0.3], next: 0, light: [-0.5, -0.7], over: false, blink: 1,
  };
  let origin = [0, 0], unit = 1, now = 0, last = 0, frame = 0, visible = true, dirty = true;

  function change(text, colour) {
    texts.skinBefore = texts.skin;
    texts.skin = text;
    state.before = state.colour;
    state.colour = colour;
    state.wave = calm ? 2000 : 0;
    write.skinBefore();
    write.skin();
    draw();
  }

  /** A typed colour name counts, too. */
  function named(text) {
    const pen = named.pen || (named.pen = document.createElement("canvas").getContext("2d"));
    for (const word of text.toLowerCase().split(/[^a-z0-9#]+/).reverse()) {
      if (word.length < 3 || (word.startsWith("#") && !/^#([0-9a-f]{3}|[0-9a-f]{6})$/.test(word))) continue;
      pen.fillStyle = "#010203";
      pen.fillStyle = word;
      if (pen.fillStyle === "#010203") continue;
      const parts = [1, 3, 5].map((i) => parseInt(pen.fillStyle.slice(i, i + 2), 16) / 255);
      const most = Math.max(...parts);
      return most < 0.55 ? parts.map((v) => v + 0.55 - most) : parts;
    }
    return null;
  }

  window.csSkin = {
    /** While somebody types */
    type(text) {
      const colour = named(text) || state.colour;
      if (state.wave < 1200) state.wave = 2000;
      if (colour !== state.colour) return change(text, colour);
      texts.skin = text;
      write.skin();
      draw();
    },
    /** Enter: the tongue catches the command. */
    run(text) {
      const field = input.getBoundingClientRect(), box = canvas.getBoundingClientRect();
      const shown = Math.min(field.width - 20, 14 + text.length * 8);
      state.prey = [(field.left - box.left + shown) * ratio, (field.top - box.top + field.height / 2) * ratio];
      state.caught = now;
      state.waiting = null;
      texts.skin = text;
      write.skin();
      draw();
    },
    /** There is no answer yet: back to the colour of rest. */
    wait(text) {
      const colour = named(text) || COLOURS.rest;
      if (colour !== state.colour) change(text, colour);
    },
    /** The engine has answered: the colour runs from the mouth to the tail. */
    answer(command, result) {
      const { execution, mitre, synthesized_rules: rules } = result;
      const rule = rules.snort3 || rules.modsecurity || rules.nftables || rules.iptables;
      const kind = execution.path_taken !== "fast_path" ? "slow" : rule ? "rule" : mitre.matches.length ? "technique" : "none";
      texts.wall += `\n$ ${command}\n${execution.terminal}`;
      texts.truth += `\n${note({ command, path: `${execution.path_taken}, exit code ${execution.exit_code}, ${execution.latency_ms === undefined ? "recorded" : `${execution.latency_ms} ms`}`, technique: mitre.matches.length ? `${mitre.technique_id} ${mitre.technique_name}` : "none", rule: rule || `none (${rules.reason})` })}`;
      write.wall();
      write.truth();
      const go = () => change(command, named(command) || COLOURS[kind]);
      if (calm || now - state.caught > 0.42) go();
      else state.waiting = go;
      return kind;
    },
    reveal(on) {
      state.open = on;
      if (calm) state.lensSize = on ? 9999 : 0;
      draw();
    },
  };

  const note = (step) => Object.entries(step).map(([name, value]) => `${name.padEnd(9)} ${value}`).join("\n");

  // ---------------------------------------------------------------- size and time

  function resize() {
    ratio = Math.min(devicePixelRatio || 1, 1.5);
    const width = Math.round(canvas.clientWidth * ratio), height = Math.round(canvas.clientHeight * ratio);
    if (width < 100 || height < 100) return;
    if (canvas.width !== width || canvas.height !== height) Object.assign(canvas, { width, height });
    const small = canvas.clientWidth < 700;
    const wanted = [Math.round((small ? 7 : 8) * ratio), Math.round((small ? 14 : 16) * ratio)];
    if (wanted[0] !== cell[0] || wanted[1] !== cell[1] || !resize.done) { cell = wanted; letters(); resize.done = true; }
    grid = [Math.ceil(width / cell[0]) + 1, Math.ceil(height / cell[1]) + 1];
    const box = stage.getBoundingClientRect(), own = canvas.getBoundingClientRect();
    unit = Math.min(box.width / WIDTH, box.height / HEIGHT) * ratio;
    origin = [(box.left - own.left + box.width / 2) * ratio - (WIDTH * unit) / 2, (box.top - own.top + box.height / 2) * ratio - (HEIGHT * unit) / 2];
    Object.values(write).forEach((one) => one());
    if (!calm && !resize.measured) calm = tooSlow();
    resize.measured = true;
    draw();
  }

  function draw() {
    dirty = true;
    if (calm) requestAnimationFrame(paint);
  }

  function paint() {
    if (!dirty || !resize.done) return;
    dirty = !calm;
    gl.viewport(0, 0, canvas.width, canvas.height);
    gl.uniform2f(at.size, canvas.width, canvas.height);
    gl.uniform2f(at.cell, ...cell);
    gl.uniform2f(at.grid, ...grid);
    gl.uniform2f(at.origin, ...origin);
    gl.uniform2f(at.eyeTurn, ...state.eye);
    gl.uniform2f(at.lens, ...(state.open && state.lensSize > 900 ? [canvas.width / 2, canvas.height / 2] : state.lens));
    gl.uniform2f(at.prey, ...state.prey);
    gl.uniform1f(at.ratio, ratio);
    gl.uniform1f(at.unit, unit);
    gl.uniform1f(at.now, now);
    gl.uniform1f(at.wave, state.wave);
    gl.uniform1f(at.lensSize, state.lensSize * ratio);
    gl.uniform1f(at.tongue, state.tongue);
    gl.uniform1f(at.blink, state.blink);
    gl.uniform1f(at.sway, calm ? 0 : Math.sin(now * 0.8) * 0.5 + Math.sin(now * 2.3) * 0.18);
    gl.uniform3f(at.colour, ...state.colour);
    gl.uniform3f(at.before, ...state.before);
    gl.uniform3f(at.pointer, ...state.light, 0);
    gl.drawArrays(gl.TRIANGLES, 0, 3);
  }

  const near = (value, goal, speed, passed) => value + (goal - value) * (1 - Math.exp(-speed * passed));

  function step(time) {
    frame = requestAnimationFrame(step);
    const passed = Math.min(0.05, (time - last) / 1000);
    last = time;
    now += passed;

    // The tongue is fast on its way out and slower on its way back.
    const since = now - state.caught;
    state.tongue = since < 0.1 ? since / 0.1 : since < 0.17 ? 1 : since < 0.42 ? 1 - Math.pow((since - 0.17) / 0.25, 1.6) : 0;
    if (state.waiting && since > 0.42) { state.waiting(); state.waiting = null; }
    if (state.wave < 1400) state.wave += passed * 1250;

    // The eye looks at the pointer. If nothing moves, it looks around in jumps.
    if (now > state.next) {
      state.next = now + 0.7 + Math.random() * 2.2;
      if (!state.over) state.goal = [Math.random() * 1.7 - 1, Math.random() * 1.6 - 0.8];
      if (Math.random() < 0.25) state.blinked = now;
    }
    state.eye = state.eye.map((v, i) => near(v, state.goal[i], state.over ? 9 : 22, passed));
    state.blink = Math.min(1, Math.abs(now - (state.blinked ?? -9) - 0.09) / 0.09);
    state.lensSize = near(state.lensSize, state.open ? 2600 : state.wanted, state.open ? 2.2 : 8, passed);
    if (state.lensSize < 1.5 && !state.open && !state.wanted) state.lensSize = 0;
    paint();
  }

  /**
   * Is this computer too slow for a moving picture? Measured once, before the first one: the shortest of
   * three drawings. The time between two frames says nothing, a covered window gets one frame per second.
   */
  function tooSlow() {
    const pixel = new Uint8Array(4);
    const once = () => {
      const start = performance.now();
      dirty = true;
      paint();
      gl.readPixels(0, 0, 1, 1, gl.RGBA, gl.UNSIGNED_BYTE, pixel); // waits until all is drawn
      return performance.now() - start;
    };
    once(); // builds the shader
    return Math.min(once(), once(), once()) >= 80;
  }

  function run() {
    cancelAnimationFrame(frame);
    if (!calm && visible && !document.hidden) frame = requestAnimationFrame((time) => { last = time; step(time); });
  }

  // The lens follows the pointer. A finger moves it over the animal; the page still scrolls.
  function follow(event) {
    const box = canvas.getBoundingClientRect();
    const x = event.clientX - box.left, y = event.clientY - box.top;
    const mouse = event.pointerType === "mouse";
    const onCanvas = event.target === canvas;
    state.over = y > 0 && y < box.height;
    state.lens = [x * ratio, y * ratio];
    state.wanted = onCanvas && (mouse || event.type !== "pointerup") ? Math.min(150, box.width * 0.24) : 0;
    const eye = [(origin[0] + EYE[0] * unit) / ratio, (origin[1] + EYE[1] * unit) / ratio];
    const d = [x - eye[0], y - eye[1]], length = Math.hypot(...d) || 1;
    state.goal = d.map((v) => (v / length) * Math.min(1, length / 160));
    state.light = [(x / box.width - 0.5) * 1.5, (y / box.height - 0.6) * 1.5];
    if (calm) { state.lensSize = state.open ? 9999 : state.wanted; state.eye = state.goal; draw(); }
  }
  hero.addEventListener("pointermove", follow, { passive: true });
  hero.addEventListener("pointerdown", follow, { passive: true });
  hero.addEventListener("pointerup", follow, { passive: true });
  for (const name of ["pointerleave", "pointercancel"]) hero.addEventListener(name, () => { state.wanted = 0; state.over = false; if (calm && !state.open) { state.lensSize = 0; draw(); } });
  document.addEventListener("visibilitychange", run);
  new IntersectionObserver(([entry]) => { visible = entry.isIntersecting; run(); }).observe(canvas);

  Promise.all([loaded, document.fonts.load('600 14px "JetBrains Mono"').catch(() => {})]).then(([demo]) => {
    texts.wall = Object.values(demo.scenarios).flatMap((scene) => scene.chameleonshell).map((step) => `$ ${step.command}\n${step.output}`).join("\n");
    texts.truth = demo.killchain.map(({ command, path, tactic, technique, risk, rule }) => note({ command, path, tactic, technique, risk, rule })).join("\n");
    resize();
    new ResizeObserver(resize).observe(hero);
    run();
  }).catch(() => hero.classList.add("no-skin"));
})();
