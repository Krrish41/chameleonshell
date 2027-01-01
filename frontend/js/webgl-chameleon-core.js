/**
 * The 3D core of the home page (Three.js): a geodesic sphere, an inner octahedron and one orbit ring.
 * It turns slowly, speeds up with the cursor, can be dragged and zoomed, and flashes when a probe runs.
 * Nothing is drawn while it is outside the window. With reduced motion, or if the processor has to draw,
 * there is a new picture only when something changed.
 */

let coreState = {
  mode: 'shield', // 'shield' | 'radar' | 'canary'
  isThreatPulsing: false,
  threatDecay: 0,
};

function initHeroWebGLCore() {
  const container = document.getElementById('hero-canvas-container');
  if (!container || !window.THREE) {
    if (!window.THREE) {
      console.warn('[WebGL Core] THREE is not loaded on window.');
    }
    return;
  }

  // Prevent duplicate canvas instantiation
  if (container.querySelector('canvas')) {
    return;
  }

  const canvas = document.createElement('canvas');
  const gl = canvas.getContext('webgl2', { alpha: true, antialias: true, powerPreference: 'high-performance' });
  if (!gl) {
    container.classList.add('no-core');
    return;
  }

  const w = container.clientWidth || 480;
  const h = container.clientHeight || 420;

  const scene = new THREE.Scene();
  const camera = new THREE.PerspectiveCamera(56, w / h, 0.1, 1000);
  camera.position.z = 4.85;

  const renderer = new THREE.WebGLRenderer({ canvas, context: gl, alpha: true, antialias: true });
  renderer.setSize(w, h);
  renderer.setPixelRatio(Math.min(window.devicePixelRatio, 2));

  // Mount canvas before HUD overlay to keep HUD visible on top
  const hud = container.querySelector('.canvas-overlay-hud');
  if (hud) {
    container.insertBefore(renderer.domElement, hud);
  } else {
    container.appendChild(renderer.domElement);
  }

  // 1. Group for all rotating elements
  const coreGroup = new THREE.Group();
  scene.add(coreGroup);

  // 2. Outer icosahedron wireframe (detail 1: 80 triangles)
  const outerGeo = new THREE.IcosahedronGeometry(2.08, 1);
  const outerMat = new THREE.MeshBasicMaterial({
    color: 0xD4FF00,
    wireframe: true,
    transparent: true,
    opacity: 0.28,
  });
  const outerMesh = new THREE.Mesh(outerGeo, outerMat);
  coreGroup.add(outerMesh);

  // 3. Points on the vertices
  const vertexPositions = outerGeo.attributes.position.array;
  const vertexPointsGeo = new THREE.BufferGeometry();
  vertexPointsGeo.setAttribute('position', new THREE.BufferAttribute(vertexPositions, 3));
  const vertexMat = new THREE.PointsMaterial({
    color: 0xD4FF00,
    size: 0.024,
    transparent: true,
    opacity: 0.6,
  });
  const vertexPoints = new THREE.Points(vertexPointsGeo, vertexMat);
  coreGroup.add(vertexPoints);

  // 4. Orbit ring
  const ringGeo = new THREE.RingGeometry(2.44, 2.455, 64);
  const ringMat = new THREE.MeshBasicMaterial({
    color: 0x00FF9D,
    wireframe: true,
    transparent: true,
    opacity: 0.18,
    side: THREE.DoubleSide,
  });
  const orbitRing = new THREE.Mesh(ringGeo, ringMat);
  orbitRing.rotation.x = Math.PI / 3.2;
  coreGroup.add(orbitRing);

  // 5. Inner octahedron and sphere
  const innerLatticeGeo = new THREE.OctahedronGeometry(0.72, 0);
  const innerLatticeMat = new THREE.MeshBasicMaterial({
    color: 0x00FF9D,
    wireframe: true,
    transparent: true,
    opacity: 0.45,
  });
  const innerLattice = new THREE.Mesh(innerLatticeGeo, innerLatticeMat);
  coreGroup.add(innerLattice);

  const innerGeo = new THREE.SphereGeometry(0.32, 24, 24);
  const innerMat = new THREE.MeshBasicMaterial({
    color: 0x00FF9D,
    transparent: true,
    opacity: 0.85,
  });
  const innerMesh = new THREE.Mesh(innerGeo, innerMat);
  coreGroup.add(innerMesh);

  // 6. Rotation. All speeds are for a sixtieth of a second; animate() multiplies them by the time that has passed.
  const baseRotationY = 0.0024;
  const baseRotationX = 0.0008;
  let cursorSpinBoost = 0;
  let cursorWay = 0; // pixels since the last picture
  let lastMouse = { x: window.innerWidth / 2, y: window.innerHeight / 2 };
  let targetTiltX = 0;
  let targetTiltY = 0;
  let currentTiltX = 0;
  let currentTiltY = 0;

  // Track cursor movement across page to dynamically accelerate rotation
  window.addEventListener('pointermove', (e) => {
    const dx = e.clientX - lastMouse.x;
    const dy = e.clientY - lastMouse.y;
    cursorWay += Math.hypot(dx, dy);
    lastMouse = { x: e.clientX, y: e.clientY };

    // Tilt towards the cursor
    targetTiltX = (e.clientY / window.innerHeight - 0.5) * 0.22;
    targetTiltY = (e.clientX / window.innerWidth - 0.5) * 0.22;
  }, { passive: true });

  // Drag to rotate
  let isDragging = false;
  let changed = true;
  let previousDragPos = { x: 0, y: 0 };
  let dragDelta = { x: 0, y: 0 };

  renderer.domElement.addEventListener('pointerdown', (e) => {
    isDragging = true;
    previousDragPos = { x: e.clientX, y: e.clientY };
  });

  window.addEventListener('pointermove', (e) => {
    if (isDragging) {
      const dx = e.clientX - previousDragPos.x;
      const dy = e.clientY - previousDragPos.y;
      dragDelta = { x: dx * 0.005, y: dy * 0.005 };
      coreGroup.rotation.y += dragDelta.x;
      coreGroup.rotation.x += dragDelta.y;
      changed = true;
      previousDragPos = { x: e.clientX, y: e.clientY };
    }
  }, { passive: true });

  window.addEventListener('pointerup', () => {
    isDragging = false;
  });

  // Zoom control on canvas
  renderer.domElement.addEventListener('wheel', (e) => {
    e.preventDefault();
    camera.position.z += e.deltaY * 0.002;
    camera.position.z = Math.min(Math.max(camera.position.z, 3.8), 6.2);
    changed = true;
  }, { passive: false });

  const status = document.getElementById('core-status-text');
  const showMode = () => {
    if (!status) return;
    status.textContent = `CORE: ${coreState.mode.toUpperCase()}`;
    status.style.color = '';
  };

  // Flash when a probe runs
  window.triggerCoreThreatPulse = function (threatType = 'probe', customText = null) {
    coreState.isThreatPulsing = true;
    coreState.threatDecay = 1.0;
    cursorSpinBoost += 0.012; // Kinetic spin burst on threat inject

    if (threatType === 'crimson') {
      outerMat.color.setHex(0xFF2A54);
      vertexMat.color.setHex(0xFF2A54);
      innerMat.color.setHex(0xFF2A54);
      innerLatticeMat.color.setHex(0xFF2A54);
    } else if (threatType === 'canary') {
      outerMat.color.setHex(0xFFAA00);
      vertexMat.color.setHex(0xFFAA00);
      innerMat.color.setHex(0xFFAA00);
      innerLatticeMat.color.setHex(0xFFAA00);
    } else {
      outerMat.color.setHex(0xD4FF00);
      vertexMat.color.setHex(0xD4FF00);
      innerMat.color.setHex(0x00FF9D);
      innerLatticeMat.color.setHex(0x00FF9D);
    }

    coreGroup.rotation.y += 0.12;
    coreGroup.rotation.x += 0.04;

    if (status) {
      status.textContent = customText ? `PROBE: ${customText}` : 'PROBE';
      status.style.color = threatType === 'crimson' ? '#FF2A54' : threatType === 'canary' ? '#FFAA00' : '#D4FF00';
    }
  };

  window.setCoreMode = function (modeName) {
    coreState.mode = modeName;
    changed = true;
    if (!coreState.isThreatPulsing) showMode();
    if (modeName === 'canary') {
      outerMat.color.setHex(0xFFAA00);
      outerMat.opacity = 0.42;
      innerMat.color.setHex(0xFF2A54);
      innerLatticeMat.color.setHex(0xFFAA00);
      ringMat.color.setHex(0xFFAA00);
    } else if (modeName === 'radar') {
      outerMat.color.setHex(0x00FF9D);
      outerMat.opacity = 0.38;
      innerMat.color.setHex(0x00FF9D);
      innerLatticeMat.color.setHex(0x00FF9D);
      ringMat.color.setHex(0x00FF9D);
    } else {
      outerMat.color.setHex(0xD4FF00);
      outerMat.opacity = 0.28;
      innerMat.color.setHex(0x00FF9D);
      innerLatticeMat.color.setHex(0x00FF9D);
      ringMat.color.setHex(0x00FF9D);
    }
  };

  // Animation loop
  let clock = 0;
  let inView = true;
  let still = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  const info = gl.getExtension('WEBGL_debug_renderer_info');
  if (/swiftshader|llvmpipe|basic render|software/i.test(info ? gl.getParameter(info.UNMASKED_RENDERER_WEBGL) : '')) still = true;
  if (!still) {
    // Time for one picture; reading a pixel waits until all is drawn. The first drawing builds the shaders.
    const times = [0, 1, 2, 3].map(() => {
      const start = performance.now();
      renderer.render(scene, camera);
      gl.readPixels(0, 0, 1, 1, gl.RGBA, gl.UNSIGNED_BYTE, new Uint8Array(4));
      return performance.now() - start;
    });
    still = Math.min(...times.slice(1)) >= 80;
  }
  new IntersectionObserver(([entry]) => { inView = entry.isIntersecting; }).observe(container);
  let last = performance.now();
  function animate(time) {
    requestAnimationFrame(animate);
    // Time since the last picture in sixtieths of a second: 1 at 60 pictures a second, 0.17 at 360
    const passed = Math.max(0, Math.min(time - last, 50)) * 0.06;
    last = time;
    const way = cursorWay;
    cursorWay = 0;
    if (!inView || (still && !changed && !coreState.isThreatPulsing)) return;
    changed = coreState.isThreatPulsing;
    clock += 0.02 * passed;

    if (!still && way > passed) {
      // The cursor speeds the core up. Capped, so that the wireframe never blurs
      cursorSpinBoost = Math.min(cursorSpinBoost + Math.min(way * 0.00022, 0.0035 * passed), 0.022);
    }
    if (!isDragging && !still) {
      // The push of the cursor fades in about 1.5 seconds
      cursorSpinBoost *= Math.pow(0.952, passed);
      if (cursorSpinBoost < 0.0001) cursorSpinBoost = 0;

      coreGroup.rotation.y += (baseRotationY + cursorSpinBoost) * passed;
      coreGroup.rotation.x += (baseRotationX + cursorSpinBoost * 0.3) * passed;

      // Parallax damping
      const share = 1 - Math.pow(0.965, passed);
      currentTiltX += (targetTiltX - currentTiltX) * share;
      currentTiltY += (targetTiltY - currentTiltY) * share;
      coreGroup.position.x = currentTiltY * 0.20;
      coreGroup.position.y = -currentTiltX * 0.20;
    }

    if (!still) {
      // Secondary orbits
      orbitRing.rotation.z += 0.0022 * passed;
      innerLattice.rotation.x -= 0.002 * passed;
      innerLattice.rotation.y += 0.0025 * passed;

      // Slow pulse of the inner sphere
      const pulseScale = 1.0 + Math.sin(clock * 2.2) * 0.06;
      innerMesh.scale.set(pulseScale, pulseScale, pulseScale);
    }

    // Back to the colours of the mode
    if (coreState.isThreatPulsing) {
      coreState.threatDecay -= 0.015 * passed;
      if (coreState.threatDecay <= 0) {
        coreState.isThreatPulsing = false;
        outerMat.color.setHex(coreState.mode === 'canary' ? 0xFFAA00 : 0xD4FF00);
        vertexMat.color.setHex(0xD4FF00);
        innerMat.color.setHex(0x00FF9D);
        innerLatticeMat.color.setHex(0x00FF9D);
        showMode();
      }
    }

    renderer.render(scene, camera);
  }
  requestAnimationFrame(animate);

  // Responsive resize
  window.addEventListener('resize', () => {
    if (!container) return;
    const curW = container.clientWidth || 480;
    const curH = container.clientHeight || 420;
    camera.aspect = curW / curH;
    camera.updateProjectionMatrix();
    renderer.setSize(curW, curH);
    changed = true;
  }, { passive: true });
}

if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', initHeroWebGLCore);
} else {
  initHeroWebGLCore();
}
