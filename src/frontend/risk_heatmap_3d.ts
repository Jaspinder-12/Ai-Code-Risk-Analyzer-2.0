import * as THREE from 'three';
import { OrbitControls } from 'three/examples/jsm/controls/OrbitControls.js';
import { RoomEnvironment } from 'three/examples/jsm/environments/RoomEnvironment.js';

export interface HeatmapBucket {
  index: number;
  start_line: number;
  end_line: number;
  line_range_label: string;
  finding_count: number;
  risk_score: number;
  critical_count: number;
  high_count: number;
  medium_count: number;
  low_count: number;
  dominant_severity: string;
  focus_line: number;
  heat_intensity: number;
  bar_height_pct: number;
  sample_types_label: string;
  sample_types: string[];
}

export interface HeatmapPayload {
  total_code_lines: number;
  mid_line: number;
  affected_lines_count: number;
  hotspot_line: number | null;
  hotspot_score: number;
  hotspot_range_label: string;
  file_level_count: number;
  density_pct: number;
  max_bucket_score: number;
  buckets: HeatmapBucket[];
}

type CameraPresetName = 'iso' | 'top' | 'side' | 'hotspot';

interface TowerEntry {
  bucket: HeatmapBucket;
  group: THREE.Group;
  coreMesh: THREE.Mesh;
  capMesh: THREE.Mesh;
  hitMesh: THREE.Mesh;
  baseEmissiveHex: number;
  xPos: number;
  topY: number;
}

interface MountedController {
  mountEl: HTMLElement;
  dispose: () => void;
  setPreset: (preset: CameraPresetName) => void;
  resize: () => void;
}

// Pre-allocated scratch helpers (zero GC inside animation loop)
const _vec3A = new THREE.Vector3();
const _vec3B = new THREE.Vector3();
const _dummy = new THREE.Object3D();
const _color = new THREE.Color();

let activeController: MountedController | null = null;

function detectSoftwareWebGL(): boolean {
  try {
    const probeCanvas = document.createElement('canvas');
    const gl = probeCanvas.getContext('webgl2');
    if (!gl) return true;
    const ext = gl.getExtension('WEBGL_debug_renderer_info');
    const param = ext ? ext.UNMASKED_RENDERER_WEBGL : gl.RENDERER;
    const gpu = String(gl.getParameter(param) || '');
    gl.getExtension('WEBGL_lose_context')?.loseContext();
    return /SwiftShader|llvmpipe|softpipe|Software|Basic Render/i.test(gpu);
  } catch {
    return true;
  }
}

function severityThermalHex(sev: string, intensity: number): { albedo: number; emissive: number } {
  const s = sev.toLowerCase();
  if (s === 'critical' || (s === 'high' && intensity >= 80)) {
    return { albedo: 0xf43f5e, emissive: 0x881337 };
  }
  if (s === 'high' || intensity >= 56) {
    return { albedo: 0xf97316, emissive: 0x7c2d12 };
  }
  if (s === 'medium' || intensity >= 26) {
    return { albedo: 0xf59e0b, emissive: 0x78350f };
  }
  if (s === 'low') {
    return { albedo: 0x10b981, emissive: 0x064e3b };
  }
  return { albedo: 0x334155, emissive: 0x000000 };
}

function createRulerTexture(
  totalLines: number,
  midLine: number,
  isLight: boolean,
  maxAniso: number
): THREE.CanvasTexture {
  const canvas = document.createElement('canvas');
  canvas.width = 1024;
  canvas.height = 128;
  const ctx = canvas.getContext('2d');
  if (ctx) {
    ctx.fillStyle = isLight ? '#e2e8f0' : '#0f172a';
    ctx.fillRect(0, 0, canvas.width, canvas.height);

    ctx.strokeStyle = isLight ? '#94a3b8' : '#334155';
    ctx.lineWidth = 2;
    ctx.strokeRect(2, 2, canvas.width - 4, canvas.height - 4);

    // Millimeter tick marks across file span
    const tickCount = 48;
    for (let i = 0; i <= tickCount; i++) {
      const x = 36 + (i / tickCount) * (canvas.width - 72);
      const isMajor = i % 12 === 0;
      ctx.strokeStyle = isMajor
        ? isLight
          ? '#0e7490'
          : '#38bdf8'
        : isLight
        ? '#94a3b8'
        : '#475569';
      ctx.lineWidth = isMajor ? 3 : 1.5;
      ctx.beginPath();
      ctx.moveTo(x, 8);
      ctx.lineTo(x, isMajor ? 42 : 24);
      ctx.stroke();
    }

    ctx.font = '700 30px "JetBrains Mono", monospace';
    ctx.fillStyle = isLight ? '#0f172a' : '#e2e8f0';
    ctx.textBaseline = 'bottom';

    ctx.textAlign = 'left';
    ctx.fillText('L1', 34, 112);

    ctx.textAlign = 'center';
    ctx.fillText(`L${midLine}`, canvas.width / 2, 112);

    ctx.textAlign = 'right';
    ctx.fillText(`L${totalLines}`, canvas.width - 34, 112);
  }

  const tex = new THREE.CanvasTexture(canvas);
  tex.colorSpace = THREE.SRGBColorSpace;
  tex.anisotropy = Math.max(1, maxAniso);
  tex.needsUpdate = true;
  return tex;
}

function createContactShadowTexture(): THREE.CanvasTexture {
  const canvas = document.createElement('canvas');
  canvas.width = 256;
  canvas.height = 256;
  const ctx = canvas.getContext('2d');
  if (ctx) {
    const grad = ctx.createRadialGradient(128, 128, 22, 128, 128, 124);
    grad.addColorStop(0, 'rgba(2, 6, 23, 0.62)');
    grad.addColorStop(0.55, 'rgba(2, 6, 23, 0.24)');
    grad.addColorStop(1, 'rgba(2, 6, 23, 0)');
    ctx.fillStyle = grad;
    ctx.fillRect(0, 0, 256, 256);
  }
  const tex = new THREE.CanvasTexture(canvas);
  tex.colorSpace = THREE.SRGBColorSpace;
  tex.needsUpdate = true;
  return tex;
}

function createBrushedMetalRoughnessTexture(): THREE.CanvasTexture {
  const canvas = document.createElement('canvas');
  canvas.width = 256;
  canvas.height = 256;
  const ctx = canvas.getContext('2d');
  if (ctx) {
    ctx.fillStyle = '#888888';
    ctx.fillRect(0, 0, 256, 256);
    for (let y = 0; y < 256; y += 2) {
      const shade = 115 + ((y * 17) % 42);
      ctx.fillStyle = `rgb(${shade},${shade},${shade})`;
      ctx.fillRect(0, y, 256, 1);
    }
  }
  const tex = new THREE.CanvasTexture(canvas);
  tex.wrapS = THREE.RepeatWrapping;
  tex.wrapT = THREE.RepeatWrapping;
  tex.repeat.set(3, 1);
  tex.needsUpdate = true;
  return tex;
}

function createHexShape(radius: number): THREE.Shape {
  const shape = new THREE.Shape();
  for (let i = 0; i < 6; i++) {
    const angle = (i / 6) * Math.PI * 2 + Math.PI / 6;
    const x = Math.cos(angle) * radius;
    const y = Math.sin(angle) * radius;
    if (i === 0) shape.moveTo(x, y);
    else shape.lineTo(x, y);
  }
  shape.closePath();
  return shape;
}

function createRoundedSlabShape(width: number, depth: number, radius: number): THREE.Shape {
  const hw = width / 2;
  const hd = depth / 2;
  const r = Math.min(radius, hw * 0.25, hd * 0.25);
  const shape = new THREE.Shape();
  shape.moveTo(-hw + r, -hd);
  shape.lineTo(hw - r, -hd);
  shape.quadraticCurveTo(hw, -hd, hw, -hd + r);
  shape.lineTo(hw, hd - r);
  shape.quadraticCurveTo(hw, hd, hw - r, hd);
  shape.lineTo(-hw + r, hd);
  shape.quadraticCurveTo(-hw, hd, -hw, hd - r);
  shape.lineTo(-hw, -hd + r);
  shape.quadraticCurveTo(-hw, -hd, -hw + r, -hd);
  return shape;
}

export function disposeActiveRiskHeatmap3D(): void {
  if (activeController) {
    activeController.dispose();
    activeController = null;
  }
}

export function mountRiskHeatmap3D(
  shellEl: HTMLElement,
  payload: HeatmapPayload,
  options: { theme: 'dark' | 'light'; onJumpLine?: (line: number) => void }
): MountedController | null {
  disposeActiveRiskHeatmap3D();

  const mountEl = shellEl.querySelector<HTMLElement>('[data-heatmap-canvas-mount]');
  const readoutEl = shellEl.querySelector<HTMLElement>('[data-heatmap-3d-readout]');
  const fallbackEl = shellEl.querySelector<HTMLElement>('[data-heatmap-3d-fallback]');
  if (!mountEl) return null;

  const buckets = Array.isArray(payload.buckets) ? payload.buckets : [];
  if (buckets.length === 0) return null;

  const isLight = options.theme === 'light';
  const isSoftwareGl = detectSoftwareWebGL();

  let renderer: THREE.WebGLRenderer;
  try {
    renderer = new THREE.WebGLRenderer({
      antialias: !isSoftwareGl,
      powerPreference: 'high-performance',
    });
  } catch {
    if (fallbackEl) fallbackEl.classList.remove('hidden');
    return null;
  }

  renderer.outputColorSpace = THREE.SRGBColorSpace;
  renderer.toneMapping = THREE.ACESFilmicToneMapping;
  renderer.toneMappingExposure = 1.1;
  renderer.setPixelRatio(isSoftwareGl ? 1 : Math.min(window.devicePixelRatio || 1, 2));
  renderer.shadowMap.enabled = !isSoftwareGl;
  renderer.shadowMap.type = THREE.PCFSoftShadowMap;

  mountEl.innerHTML = '';
  renderer.domElement.style.width = '100%';
  renderer.domElement.style.height = '100%';
  renderer.domElement.style.display = 'block';
  mountEl.appendChild(renderer.domElement);

  const initialWidth = Math.max(mountEl.clientWidth || 560, 280);
  const initialHeight = Math.max(mountEl.clientHeight || 320, 240);
  renderer.setSize(initialWidth, initialHeight, false);

  const scene = new THREE.Scene();
  const bgColorHex = isLight ? 0xeaf0f6 : 0x070d1a;
  scene.background = new THREE.Color(bgColorHex);
  scene.fog = new THREE.FogExp2(bgColorHex, 0.026);

  // Procedural studio environment reflection on all devices
  const pmremGenerator = new THREE.PMREMGenerator(renderer);
  const envTarget = pmremGenerator.fromScene(new RoomEnvironment(), 0.04);
  scene.environment = envTarget.texture;
  pmremGenerator.dispose();

  const camera = new THREE.PerspectiveCamera(42, initialWidth / initialHeight, 0.1, 100);
  const controls = new OrbitControls(camera, renderer.domElement);
  controls.enableDamping = !isSoftwareGl;
  controls.dampingFactor = 0.06;
  controls.maxPolarAngle = Math.PI * 0.48;
  controls.minDistance = 3.2;
  controls.maxDistance = 26;

  // Three-point studio rig: warm key + cool Hemisphere fill + rim backlight
  const keyLight = new THREE.DirectionalLight(0xfff1dc, 2.2);
  keyLight.position.set(6, 11, 7);
  keyLight.castShadow = !isSoftwareGl;
  keyLight.shadow.mapSize.set(1024, 1024);
  keyLight.shadow.camera.near = 1;
  keyLight.shadow.camera.far = 30;
  keyLight.shadow.camera.left = -9;
  keyLight.shadow.camera.right = 9;
  keyLight.shadow.camera.top = 9;
  keyLight.shadow.camera.bottom = -9;
  keyLight.shadow.bias = -0.0005;
  keyLight.shadow.normalBias = 0.02;
  scene.add(keyLight);

  const hemiLight = new THREE.HemisphereLight(
    isLight ? 0xe0f2fe : 0x93c5fd,
    isLight ? 0xcbd5e1 : 0x0f172a,
    isLight ? 0.95 : 0.78
  );
  hemiLight.position.set(0, 14, 0);
  scene.add(hemiLight);

  const rimLight = new THREE.DirectionalLight(0x67e8f9, 0.9);
  rimLight.position.set(-7, 5, -7);
  scene.add(rimLight);

  // Track resources for clean disposal
  const geometries: THREE.BufferGeometry[] = [];
  const materials: THREE.Material[] = [];
  const textures: THREE.Texture[] = [];

  const trackGeo = <T extends THREE.BufferGeometry>(g: T): T => {
    geometries.push(g);
    return g;
  };
  const trackMat = <T extends THREE.Material>(m: T): T => {
    materials.push(m);
    return m;
  };
  const trackTex = <T extends THREE.Texture>(t: T): T => {
    textures.push(t);
    return t;
  };

  const brushedRoughTex = trackTex(createBrushedMetalRoughnessTexture());
  const shadowTex = trackTex(createContactShadowTexture());
  const rulerTex = trackTex(
    createRulerTexture(
      payload.total_code_lines,
      payload.mid_line,
      isLight,
      renderer.capabilities.getMaxAnisotropy()
    )
  );

  // Ground studio plane & soft contact shadow directly beneath chassis
  const deckSpanX = Math.max(7.6, Math.min(13.2, buckets.length * 0.26 + 1.4));
  const deckDepthZ = 3.2;
  const footHeight = 0.12;
  const deckThickness = 0.22;
  const deckTopY = footHeight + deckThickness;

  const floorMat = trackMat(
    new THREE.MeshStandardMaterial({
      color: isLight ? 0xdde5ef : 0x091122,
      roughness: 0.92,
      metalness: 0.05,
    })
  );
  const floorGeo = trackGeo(new THREE.PlaneGeometry(60, 60));
  floorGeo.rotateX(-Math.PI / 2);
  const floorMesh = new THREE.Mesh(floorGeo, floorMat);
  floorMesh.position.y = 0;
  floorMesh.receiveShadow = true;
  scene.add(floorMesh);

  const contactGeo = trackGeo(new THREE.PlaneGeometry(deckSpanX * 1.35, deckDepthZ * 1.95));
  contactGeo.rotateX(-Math.PI / 2);
  const contactMat = trackMat(
    new THREE.MeshBasicMaterial({
      map: shadowTex,
      transparent: true,
      depthWrite: false,
      opacity: isLight ? 0.28 : 0.55,
    })
  );
  const contactPlane = new THREE.Mesh(contactGeo, contactMat);
  contactPlane.position.y = 0.004;
  scene.add(contactPlane);

  // Composite Diagnostic Base Chassis Group (7+ distinct parts grounded at y = 0)
  const chassisGroup = new THREE.Group();

  const chassisSlabMat = trackMat(
    new THREE.MeshStandardMaterial({
      color: isLight ? 0xf8fafc : 0x111a2e,
      roughness: 0.68,
      metalness: 0.28,
    })
  );
  const trimAlloyMat = trackMat(
    new THREE.MeshPhysicalMaterial({
      color: isLight ? 0x64748b : 0x94a3b8,
      roughness: 0.18,
      metalness: 0.9,
      roughnessMap: brushedRoughTex,
      anisotropy: 0.75,
    })
  );
  const footMat = trackMat(
    new THREE.MeshStandardMaterial({
      color: isLight ? 0x334155 : 0x1e293b,
      roughness: 0.8,
      metalness: 0.25,
    })
  );

  // Primary beveled chassis slab
  const slabShape = createRoundedSlabShape(deckSpanX, deckDepthZ, 0.22);
  const slabGeo = trackGeo(
    new THREE.ExtrudeGeometry(slabShape, {
      steps: 1,
      depth: deckThickness - 0.06,
      bevelEnabled: true,
      bevelThickness: 0.03,
      bevelSize: 0.03,
      bevelSegments: 2,
    })
  );
  slabGeo.rotateX(-Math.PI / 2);
  slabGeo.computeTangents();
  const slabMesh = new THREE.Mesh(slabGeo, chassisSlabMat);
  slabMesh.position.y = footHeight + 0.03;
  slabMesh.castShadow = true;
  slabMesh.receiveShadow = true;
  chassisGroup.add(slabMesh);

  // 4 machined LatheGeometry stabilization feet (flush on y = 0)
  const footProfile = [
    new THREE.Vector2(0.0, 0.0),
    new THREE.Vector2(0.24, 0.0),
    new THREE.Vector2(0.24, 0.05),
    new THREE.Vector2(0.18, 0.08),
    new THREE.Vector2(0.18, footHeight),
    new THREE.Vector2(0.0, footHeight),
  ];
  const footGeo = trackGeo(new THREE.LatheGeometry(footProfile, 20));
  const fx = deckSpanX / 2 - 0.45;
  const fz = deckDepthZ / 2 - 0.38;
  for (const [xSign, zSign] of [
    [-1, -1],
    [1, -1],
    [-1, 1],
    [1, 1],
  ]) {
    const footMesh = new THREE.Mesh(footGeo, footMat);
    footMesh.position.set(xSign * fx, 0, zSign * fz);
    footMesh.castShadow = true;
    chassisGroup.add(footMesh);
  }

  // Dual longitudinal brushed-alloy accent guide rails
  const railGeo = trackGeo(new THREE.BoxGeometry(deckSpanX - 0.3, 0.055, 0.09));
  for (const zSign of [-1, 1]) {
    const rail = new THREE.Mesh(railGeo, trimAlloyMat);
    rail.position.set(0, deckTopY + 0.028, zSign * (deckDepthZ / 2 - 0.22));
    rail.castShadow = true;
    chassisGroup.add(rail);
  }

  // Front procedural CanvasTexture line-number ruler strip (with polygonOffset anti-z-fighting)
  const rulerGeo = trackGeo(new THREE.PlaneGeometry(deckSpanX - 0.8, 0.44));
  rulerGeo.rotateX(-Math.PI / 2);
  const rulerMat = trackMat(
    new THREE.MeshStandardMaterial({
      map: rulerTex,
      roughness: 0.45,
      metalness: 0.15,
      polygonOffset: true,
      polygonOffsetFactor: -1,
      polygonOffsetUnits: -1,
    })
  );
  const rulerMesh = new THREE.Mesh(rulerGeo, rulerMat);
  rulerMesh.position.set(0, deckTopY + 0.02, deckDepthZ / 2 - 0.58);
  chassisGroup.add(rulerMesh);

  scene.add(chassisGroup);

  // Base InstancedMesh Pads for every line bucket across the file span
  const usableSpanX = deckSpanX - 1.0;
  const stepX = buckets.length > 1 ? usableSpanX / (buckets.length - 1) : 0;
  const colRadius = Math.min(0.2, Math.max(0.065, usableSpanX / Math.max(buckets.length * 2.4, 8)));

  const padGeo = trackGeo(new THREE.CylinderGeometry(colRadius * 1.15, colRadius * 1.25, 0.04, 6));
  const padMat = trackMat(
    new THREE.MeshStandardMaterial({
      color: 0xffffff,
      roughness: 0.65,
      metalness: 0.35,
    })
  );
  const padsInstanced = new THREE.InstancedMesh(padGeo, padMat, buckets.length);
  padsInstanced.receiveShadow = true;

  for (let i = 0; i < buckets.length; i++) {
    const b = buckets[i];
    const xPos = buckets.length === 1 ? 0 : -usableSpanX / 2 + i * stepX;
    _dummy.position.set(xPos, deckTopY + 0.02, -0.15);
    _dummy.rotation.set(0, 0, 0);
    _dummy.scale.set(1, 1, 1);
    _dummy.updateMatrix();
    padsInstanced.setMatrixAt(i, _dummy.matrix);

    if (b.finding_count === 0) {
      _color.setHex(isLight ? 0xcbd5e1 : 0x1e293b);
    } else {
      const { albedo } = severityThermalHex(b.dominant_severity, b.heat_intensity);
      _color.setHex(albedo).multiplyScalar(0.55);
    }
    padsInstanced.setColorAt(i, _color);
  }
  padsInstanced.instanceMatrix.needsUpdate = true;
  if (padsInstanced.instanceColor) padsInstanced.instanceColor.needsUpdate = true;
  padsInstanced.computeBoundingSphere();
  scene.add(padsInstanced);

  // Composite Multi-Part Risk Columns (collar + beveled hex spire + brushed cap + raycast hitbox)
  const collarGeo = trackGeo(
    new THREE.CylinderGeometry(colRadius * 0.98, colRadius * 1.1, 0.08, 6)
  );
  const collarMat = trackMat(
    new THREE.MeshStandardMaterial({
      color: isLight ? 0x475569 : 0x1e293b,
      roughness: 0.78,
      metalness: 0.22,
    })
  );
  const hexShape = createHexShape(colRadius * 0.82);
  const unitCoreGeo = trackGeo(
    new THREE.ExtrudeGeometry(hexShape, {
      steps: 1,
      depth: 1,
      bevelEnabled: true,
      bevelThickness: 0.018,
      bevelSize: 0.015,
      bevelSegments: 2,
    })
  );
  unitCoreGeo.rotateX(-Math.PI / 2);
  const capGeo = trackGeo(
    new THREE.CylinderGeometry(colRadius * 0.72, colRadius * 0.84, 0.06, 6)
  );
  const hitGeo = trackGeo(
    new THREE.BoxGeometry(Math.max(colRadius * 2.5, 0.24), 1, Math.max(colRadius * 2.5, 0.7))
  );
  const hitMat = trackMat(
    new THREE.MeshBasicMaterial({
      transparent: true,
      opacity: 0,
      depthWrite: false,
    })
  );

  const towers: TowerEntry[] = [];
  const hitTargets: THREE.Object3D[] = [];
  const curvePoints: THREE.Vector3[] = [];
  let hotspotEntry: TowerEntry | null = null;

  for (let i = 0; i < buckets.length; i++) {
    const b = buckets[i];
    const xPos = buckets.length === 1 ? 0 : -usableSpanX / 2 + i * stepX;

    if (b.finding_count === 0) {
      // Invisible low-profile raycast target so clicking empty line buckets also jumps cleanly
      const cleanHit = new THREE.Mesh(hitGeo, hitMat);
      cleanHit.scale.set(1, 0.35, 1);
      cleanHit.position.set(xPos, deckTopY + 0.18, -0.15);
      cleanHit.layers.set(1);
      cleanHit.userData.bucketIndex = i;
      cleanHit.userData.towerIndex = -1;
      scene.add(cleanHit);
      hitTargets.push(cleanHit);
      continue;
    }

    const towerGroup = new THREE.Group();
    const baseY = deckTopY + 0.04;
    towerGroup.position.set(xPos, baseY, -0.15);

    const collar = new THREE.Mesh(collarGeo, collarMat);
    collar.position.y = 0.04;
    collar.castShadow = true;
    towerGroup.add(collar);

    const coreHeight = 0.38 + (b.heat_intensity / 100) * 2.15;
    const { albedo, emissive } = severityThermalHex(b.dominant_severity, b.heat_intensity);
    const coreMat = trackMat(
      new THREE.MeshStandardMaterial({
        color: albedo,
        emissive,
        emissiveIntensity: 0.45,
        roughness: 0.28,
        metalness: 0.22,
      })
    );
    const coreMesh = new THREE.Mesh(unitCoreGeo, coreMat);
    coreMesh.scale.set(1, coreHeight, 1);
    coreMesh.position.y = 0.08;
    coreMesh.castShadow = true;
    coreMesh.receiveShadow = true;
    towerGroup.add(coreMesh);

    const capMat = trackMat(
      new THREE.MeshPhysicalMaterial({
        color: isLight ? 0x94a3b8 : 0xe2e8f0,
        roughness: 0.16,
        metalness: 0.9,
        emissive: emissive,
        emissiveIntensity: 0.15,
      })
    );
    const capMesh = new THREE.Mesh(capGeo, capMat);
    const capY = 0.08 + coreHeight + 0.04;
    capMesh.position.y = capY;
    capMesh.castShadow = true;
    towerGroup.add(capMesh);

    const isHotspot =
      payload.hotspot_line !== null &&
      payload.hotspot_line >= b.start_line &&
      payload.hotspot_line <= b.end_line;

    if (isHotspot) {
      // Peak Hotspot Beacon: multi-part Lathe spire + halo ring
      const beaconProfile = [
        new THREE.Vector2(0.0, 0.0),
        new THREE.Vector2(colRadius * 0.48, 0.0),
        new THREE.Vector2(colRadius * 0.24, 0.16),
        new THREE.Vector2(colRadius * 0.05, 0.34),
        new THREE.Vector2(0.0, 0.38),
      ];
      const beaconGeo = trackGeo(new THREE.LatheGeometry(beaconProfile, 16));
      const beaconMat = trackMat(
        new THREE.MeshPhysicalMaterial({
          color: 0xf43f5e,
          emissive: 0xe11d48,
          emissiveIntensity: 0.75,
          roughness: 0.2,
          metalness: 0.65,
        })
      );
      const beaconMesh = new THREE.Mesh(beaconGeo, beaconMat);
      beaconMesh.position.y = capY + 0.04;
      towerGroup.add(beaconMesh);

      const ringPts: THREE.Vector3[] = [];
      const ringRadius = colRadius * 1.35;
      for (let s = 0; s <= 24; s++) {
        const theta = (s / 24) * Math.PI * 2;
        ringPts.push(new THREE.Vector3(Math.cos(theta) * ringRadius, 0, Math.sin(theta) * ringRadius));
      }
      const ringCurve = new THREE.CatmullRomCurve3(ringPts, true);
      const ringGeo = trackGeo(new THREE.TubeGeometry(ringCurve, 32, 0.022, 8, true));
      const ringMat = trackMat(
        new THREE.MeshStandardMaterial({
          color: 0xfda4af,
          emissive: 0xf43f5e,
          emissiveIntensity: 0.6,
          roughness: 0.25,
          metalness: 0.85,
        })
      );
      const ringMesh = new THREE.Mesh(ringGeo, ringMat);
      ringMesh.position.y = capY + 0.2;
      towerGroup.add(ringMesh);
    }

    const totalHeight = capY + 0.3;
    const hitMesh = new THREE.Mesh(hitGeo, hitMat);
    hitMesh.scale.set(1, totalHeight + 0.3, 1);
    hitMesh.position.set(xPos, baseY + totalHeight * 0.5, -0.15);
    hitMesh.layers.set(1);
    hitMesh.userData.bucketIndex = i;
    hitMesh.userData.towerIndex = towers.length;
    scene.add(hitMesh);
    hitTargets.push(hitMesh);

    scene.add(towerGroup);

    const entry: TowerEntry = {
      bucket: b,
      group: towerGroup,
      coreMesh,
      capMesh,
      hitMesh,
      baseEmissiveHex: emissive,
      xPos,
      topY: baseY + capY,
    };
    towers.push(entry);
    curvePoints.push(new THREE.Vector3(xPos, baseY + capY + 0.14, -0.15));
    if (isHotspot || !hotspotEntry) {
      hotspotEntry = entry;
    }
  }

  // Signal / Taint Cluster Conduit Arc linking populated vulnerability hotspots
  if (curvePoints.length >= 2) {
    const conduitCurve = new THREE.CatmullRomCurve3(curvePoints);
    const conduitGeo = trackGeo(new THREE.TubeGeometry(conduitCurve, Math.min(96, curvePoints.length * 14), 0.024, 8, false));
    const conduitMat = trackMat(
      new THREE.MeshStandardMaterial({
        color: isLight ? 0x0e7490 : 0x22d3ee,
        emissive: isLight ? 0x0891b2 : 0x06b6d4,
        emissiveIntensity: 0.45,
        roughness: 0.3,
        metalness: 0.75,
        transparent: true,
        opacity: 0.85,
      })
    );
    const conduitMesh = new THREE.Mesh(conduitGeo, conduitMat);
    scene.add(conduitMesh);
  }

  // Camera Preset System with Exponential Damping
  const presetDesiredPos = new THREE.Vector3(0, 5.2, 8.6);
  const presetDesiredTarget = new THREE.Vector3(0, 1.0, -0.15);
  let transitionActive = false;

  const computePreset = (preset: CameraPresetName) => {
    if (preset === 'top') {
      presetDesiredPos.set(0, 11.4, 0.85);
      presetDesiredTarget.set(0, deckTopY, -0.15);
    } else if (preset === 'side') {
      presetDesiredPos.set(0, 2.35, 9.8);
      presetDesiredTarget.set(0, 1.25, -0.15);
    } else if (preset === 'hotspot' && hotspotEntry) {
      presetDesiredPos.set(hotspotEntry.xPos + 2.4, Math.max(2.6, hotspotEntry.topY + 1.5), 3.8);
      presetDesiredTarget.set(hotspotEntry.xPos, Math.max(0.8, hotspotEntry.topY * 0.65), -0.15);
    } else {
      presetDesiredPos.set(deckSpanX * 0.48, 5.1, 8.4);
      presetDesiredTarget.set(0, 1.05, -0.15);
    }
  };

  computePreset('iso');
  camera.position.copy(presetDesiredPos);
  controls.target.copy(presetDesiredTarget);
  controls.update();

  if (!isSoftwareGl) {
    renderer.compile(scene, camera);
  }

  // Coalesced On-Demand Render Loop + Software WebGL afterDraw Pacing
  let frameId = 0;
  let disposed = false;
  let renderBusy = false;
  let renderDirty = false;
  let lastFrameTime = performance.now();

  const afterDraw = (cb: () => void) => {
    try {
      const gl = renderer.getContext() as WebGL2RenderingContext;
      if (!gl || typeof gl.fenceSync !== 'function') {
        frameId = window.setTimeout(cb, 80);
        return;
      }
      const sync = gl.fenceSync(gl.SYNC_GPU_COMMANDS_COMPLETE, 0);
      gl.flush();
      const poll = () => {
        if (disposed) return;
        const status = sync ? gl.getSyncParameter(sync, gl.SYNC_STATUS) : gl.SIGNALED;
        if (status === gl.UNSIGNALED) {
          frameId = window.setTimeout(poll, 5);
        } else {
          if (sync) gl.deleteSync(sync);
          frameId = window.setTimeout(cb, 80);
        }
      };
      frameId = window.setTimeout(poll, 5);
    } catch {
      frameId = window.setTimeout(cb, 80);
    }
  };

  const requestRender = () => {
    if (disposed) return;
    if (renderBusy) {
      renderDirty = true;
      return;
    }
    renderBusy = true;
    frameId = requestAnimationFrame((now) => {
      if (disposed) return;
      renderDirty = false;
      const dt = Math.min(0.05, Math.max(0.001, (now - lastFrameTime) / 1000));
      lastFrameTime = now;

      if (transitionActive) {
        const alpha = isSoftwareGl ? 1 : 1 - Math.exp(-7 * dt);
        camera.position.lerp(presetDesiredPos, alpha);
        controls.target.lerp(presetDesiredTarget, alpha);
        if (
          camera.position.distanceToSquared(presetDesiredPos) < 0.0004 &&
          controls.target.distanceToSquared(presetDesiredTarget) < 0.0004
        ) {
          camera.position.copy(presetDesiredPos);
          controls.target.copy(presetDesiredTarget);
          transitionActive = false;
        } else {
          renderDirty = true;
        }
      }

      const controlsMoved = controls.update();
      if (controlsMoved && controls.enableDamping) {
        renderDirty = true;
      }
      renderer.render(scene, camera);

      const finish = () => {
        renderBusy = false;
        if (renderDirty && !disposed) {
          requestRender();
        }
      };

      if (isSoftwareGl) {
        afterDraw(finish);
      } else {
        finish();
      }
    });
  };

  const onControlsStart = () => {
    transitionActive = false;
  };
  const onControlsChange = () => {
    requestRender();
  };
  controls.addEventListener('start', onControlsStart);
  controls.addEventListener('change', onControlsChange);

  // Throttled Raycasting on dedicated Layer 1
  const raycaster = new THREE.Raycaster();
  raycaster.layers.set(1);
  const pointerNdc = new THREE.Vector2();
  let hoveredTower: TowerEntry | null = null;
  let lastRaycastTs = 0;

  const setReadoutBucket = (b: HeatmapBucket | null) => {
    if (!readoutEl) return;
    if (!b) {
      if (payload.hotspot_line) {
        readoutEl.textContent = `Peak Concentration: Line ${payload.hotspot_line} (Risk Score ${payload.hotspot_score}) · Click any bar to jump to line`;
      } else {
        readoutEl.textContent = `${payload.total_code_lines} lines scanned · 0 vulnerabilities detected`;
      }
      return;
    }
    if (b.finding_count === 0) {
      readoutEl.textContent = `${b.line_range_label} · Clean (0 findings) · Click to inspect Line ${b.start_line}`;
    } else {
      const fWord = b.finding_count === 1 ? 'finding' : 'findings';
      readoutEl.textContent = `${b.line_range_label} · ${b.finding_count} ${fWord} (${b.dominant_severity}) · Risk Score ${b.risk_score} · ${b.sample_types_label}`;
    }
  };
  setReadoutBucket(null);

  const highlightTower = (nextTower: TowerEntry | null) => {
    if (hoveredTower && hoveredTower !== nextTower) {
      (hoveredTower.coreMesh.material as THREE.MeshStandardMaterial).emissiveIntensity = 0.45;
      (hoveredTower.capMesh.material as THREE.MeshPhysicalMaterial).emissiveIntensity = 0.15;
    }
    hoveredTower = nextTower;
    if (hoveredTower) {
      (hoveredTower.coreMesh.material as THREE.MeshStandardMaterial).emissiveIntensity = 1.05;
      (hoveredTower.capMesh.material as THREE.MeshPhysicalMaterial).emissiveIntensity = 0.65;
    }
    requestRender();
  };

  const pickBucketAtPointer = (event: PointerEvent | MouseEvent): { bucket: HeatmapBucket | null; tower: TowerEntry | null } => {
    const rect = renderer.domElement.getBoundingClientRect();
    if (rect.width <= 0 || rect.height <= 0) return { bucket: null, tower: null };
    pointerNdc.x = ((event.clientX - rect.left) / rect.width) * 2 - 1;
    pointerNdc.y = -((event.clientY - rect.top) / rect.height) * 2 + 1;
    raycaster.setFromCamera(pointerNdc, camera);
    const hits = raycaster.intersectObjects(hitTargets, false);
    if (hits.length === 0) return { bucket: null, tower: null };
    const hitObj = hits[0].object;
    const bIdx = typeof hitObj.userData.bucketIndex === 'number' ? hitObj.userData.bucketIndex : -1;
    const tIdx = typeof hitObj.userData.towerIndex === 'number' ? hitObj.userData.towerIndex : -1;
    const bucket = bIdx >= 0 && bIdx < buckets.length ? buckets[bIdx] : null;
    const tower = tIdx >= 0 && tIdx < towers.length ? towers[tIdx] : null;
    return { bucket, tower };
  };

  let pointerDownX = 0;
  let pointerDownY = 0;

  const onPointerDown = (e: PointerEvent) => {
    pointerDownX = e.clientX;
    pointerDownY = e.clientY;
  };

  const onPointerMove = (e: PointerEvent) => {
    const now = performance.now();
    if (now - lastRaycastTs < 40) return;
    lastRaycastTs = now;
    const { bucket, tower } = pickBucketAtPointer(e);
    renderer.domElement.style.cursor = bucket ? 'pointer' : 'grab';
    setReadoutBucket(bucket);
    if (tower !== hoveredTower) {
      highlightTower(tower);
    }
  };

  const onPointerUp = (e: PointerEvent) => {
    const distSq = (e.clientX - pointerDownX) ** 2 + (e.clientY - pointerDownY) ** 2;
    if (distSq > 25) return; // Drag orbit, not click
    const { bucket } = pickBucketAtPointer(e);
    if (bucket && options.onJumpLine) {
      options.onJumpLine(bucket.focus_line || bucket.start_line);
    }
  };

  renderer.domElement.addEventListener('pointerdown', onPointerDown);
  renderer.domElement.addEventListener('pointermove', onPointerMove);
  renderer.domElement.addEventListener('pointerup', onPointerUp);

  const onContextLost = (e: Event) => {
    e.preventDefault();
    if (fallbackEl) fallbackEl.classList.remove('hidden');
  };
  const onContextRestored = () => {
    if (fallbackEl) fallbackEl.classList.add('hidden');
    requestRender();
  };
  renderer.domElement.addEventListener('webglcontextlost', onContextLost);
  renderer.domElement.addEventListener('webglcontextrestored', onContextRestored);

  const handleResize = () => {
    if (disposed) return;
    const w = Math.max(mountEl.clientWidth || 320, 240);
    const h = Math.max(mountEl.clientHeight || 260, 220);
    camera.aspect = w / h;
    camera.updateProjectionMatrix();
    renderer.setSize(w, h, false);
    requestRender();
  };

  const resizeObserver = typeof ResizeObserver !== 'undefined'
    ? new ResizeObserver(() => handleResize())
    : null;
  if (resizeObserver) resizeObserver.observe(mountEl);
  window.addEventListener('resize', handleResize);

  const controller: MountedController = {
    mountEl,
    setPreset: (preset: CameraPresetName) => {
      computePreset(preset);
      transitionActive = true;
      lastFrameTime = performance.now();
      requestRender();
    },
    resize: handleResize,
    dispose: () => {
      if (disposed) return;
      disposed = true;
      cancelAnimationFrame(frameId);
      clearTimeout(frameId);
      if (resizeObserver) resizeObserver.disconnect();
      window.removeEventListener('resize', handleResize);
      controls.removeEventListener('start', onControlsStart);
      controls.removeEventListener('change', onControlsChange);
      controls.dispose();
      renderer.domElement.removeEventListener('pointerdown', onPointerDown);
      renderer.domElement.removeEventListener('pointermove', onPointerMove);
      renderer.domElement.removeEventListener('pointerup', onPointerUp);
      renderer.domElement.removeEventListener('webglcontextlost', onContextLost);
      renderer.domElement.removeEventListener('webglcontextrestored', onContextRestored);
      for (const g of geometries) g.dispose();
      for (const m of materials) m.dispose();
      for (const t of textures) t.dispose();
      envTarget.dispose();
      renderer.dispose();
      if (renderer.domElement.parentNode === mountEl) {
        mountEl.removeChild(renderer.domElement);
      }
    },
  };

  activeController = controller;
  requestRender();
  return controller;
}

declare global {
  interface Window {
    RiskHeatmap3D?: {
      mount: typeof mountRiskHeatmap3D;
      dispose: typeof disposeActiveRiskHeatmap3D;
      setPreset: (preset: CameraPresetName) => void;
      resize: () => void;
    };
  }
}

window.RiskHeatmap3D = {
  mount: mountRiskHeatmap3D,
  dispose: disposeActiveRiskHeatmap3D,
  setPreset: (preset: CameraPresetName) => {
    activeController?.setPreset(preset);
  },
  resize: () => {
    activeController?.resize();
  },
};
