'use client';

import { useEffect, useRef } from 'react';
import * as THREE from 'three';
import { GLTFLoader } from 'three/examples/jsm/loaders/GLTFLoader.js';
import { DRACOLoader } from 'three/examples/jsm/loaders/DRACOLoader.js';
import { RoomEnvironment } from 'three/examples/jsm/environments/RoomEnvironment.js';
import { EffectComposer } from 'three/examples/jsm/postprocessing/EffectComposer.js';
import { RenderPass } from 'three/examples/jsm/postprocessing/RenderPass.js';
import { UnrealBloomPass } from 'three/examples/jsm/postprocessing/UnrealBloomPass.js';
import { OutputPass } from 'three/examples/jsm/postprocessing/OutputPass.js';
import { MeshoptDecoder } from 'three/examples/jsm/libs/meshopt_decoder.module.js';
// Added for ModelViewer (bottom of this file)
import { useState, type ReactNode } from 'react';

/* ------------------------------------------------------------------ */
/*  Per-model tuning                                                   */
/*  The camera is framed AUTOMATICALLY from the model's real size      */
/*  (measured over its whole animation loop), so you only tune "pad".  */
/* ------------------------------------------------------------------ */

interface VariantConfig {
  fov: number;
  /** 1 = model touches the edges, 1.2 = 20% breathing room. Lower = bigger model. */
  pad: number;
  /** Objects (or children of objects) whose name matches are ignored when measuring. */
  exclude: RegExp | null;
  elevation: number; // camera height angle (radians)
  swing: number; // how far the camera follows the pointer (radians)
  idleSwing: number; // slow automatic sway (radians)
  idleSpeed: number;
  bloom: { strength: number; radius: number; threshold: number };
  exposure: number;
  envIntensity: number;
  /** Multiplies emissive brightness of the model's materials (glow control). */
  emissiveScale: number;
  /** Absolute emissive brightness (ignores whatever the GLB contains). null = use emissiveScale instead. */
  emissiveOverride: number | null;
  /** Hard ceiling for emissive brightness (Blender exports can be extremely hot). 0 = no cap. */
  emissiveMax: number;
  /** Allow the automatic "brighten / replace material" rescue when the model looks dark or invisible. */
  autoRescue: boolean;
  /**
   * Per-material fixes, matched by the material's name in the GLB (applied after the global emissive settings).
   * `opacity` makes the material see-through (and stops it writing depth); `emissiveIntensity` sets its glow absolutely.
   */
  overrides: {
    match: RegExp;
    opacity?: number;
    emissiveIntensity?: number;
    color?: number;
    metalness?: number;
    roughness?: number;
  }[];
  /**
   * Replace the GLB's physical materials (clearcoat / anisotropy / extended specular) with plain standard ones.
   * Avoids black or NaN pixels in the HDR bloom pipeline. Colours, metalness, roughness and emissive are kept.
   */
  simplifyMaterials: boolean;
  /** Render both faces of opaque materials (rescues meshes with flipped normals). */
  doubleSided: boolean;
  /** Soft overall fill light so the model never falls into darkness. 0 = off. */
  fill: number;
  fog: boolean;
  hideStaticTrails: boolean;
  orbLights: boolean;
  orbLightIntensity: number;
  trailBoost: number;
  trailSize: number;
  trailOpacity: number;
  stillTime: number; // frame shown when the user prefers reduced motion
}

const VARIANTS: Record<'shield' | 'protector', VariantConfig> = {
  shield: {
    fov: 30,
    pad: 1.12,
    exclude: /floor|halo|ground|backdrop|background|wall|sky/i,
    elevation: 0.1,
    swing: 0.4,
    idleSwing: 0.16,
    idleSpeed: 0.28,
    bloom: { strength: 0.15, radius: 0.3, threshold: 1.2 },
    exposure: 1.0,
    envIntensity: 1.0,
    // The GLB's emissive strengths range from 3 to 14. Scaling keeps their relative balance.
    emissiveScale: 0.5,
    emissiveOverride: null,
    emissiveMax: 0,
    // The shield's own metals are very dark, which fools the brightness check and blows the scene out.
    autoRescue: false,
    simplifyMaterials: true,
    overrides: [
      // The egg-shaped dome around the shield (90% opaque, emissive 3): this was the white "crystal shell".
      { match: /Holographic Wire/i, opacity: 0.12, emissiveIntensity: 0.4 },
      // The light cone above the floor emitter.
      { match: /Projection Beam/i, opacity: 0.08, emissiveIntensity: 1.5 },
      // The shield's own metals are almost black in the GLB (base colour 0.01-0.06), so they reflect
      // nothing. Lifted here so the shield reads clearly against the teal background.
      { match: /Deep Navy/i, color: 0x2a5da8, metalness: 0.8, roughness: 0.35 },
      { match: /Graphite/i, color: 0x5d7288, metalness: 0.85, roughness: 0.35 },
      { match: /Black Ceramic/i, color: 0x232f3d, metalness: 0.3, roughness: 0.25 },
      { match: /Brushed Silver/i, roughness: 0.35 },
    ],
    doubleSided: false,
    fill: 0,
    fog: true,
    hideStaticTrails: false,
    orbLights: false,
    orbLightIntensity: 0,
    trailBoost: 1,
    trailSize: 0.06,
    trailOpacity: 1,
    stillTime: 2,
  },
  protector: {
    fov: 28,
    pad: 1.18,
    exclude: null,
    elevation: 0.08,
    swing: 0.9,
    idleSwing: 0.5,
    idleSpeed: 0.3,
    bloom: { strength: 0.12, radius: 0.15, threshold: 1.15 },
    exposure: 0.95,
    envIntensity: 1.0,
    emissiveScale: 0.28,
    emissiveOverride: null,
    emissiveMax: 0,
    autoRescue: true,
    simplifyMaterials: false,
    overrides: [],
    doubleSided: false,
    fill: 0,
    fog: false,
    hideStaticTrails: true,
    orbLights: true,
    orbLightIntensity: 0.3,
    trailBoost: 0.8,
    trailSize: 0.045,
    trailOpacity: 0.7,
    stillTime: 1.5,
  },
};

export interface ModelStageProps {
  src: string;
  variant: 'shield' | 'protector';
  /** Must match the colour of the page behind the canvas (bloom needs an opaque canvas). */
  background: string;
  alt: string;
  /** Wait until the stage is near the viewport before downloading the model. */
  lazy?: boolean;
  onReady?: () => void;
  /** Called with a readable message when the model cannot be loaded. */
  onError?: (message: string) => void;
}

/* ------------------------------------------------------------------ */
/*  Live comet trail that follows an orb                               */
/* ------------------------------------------------------------------ */

const TRAIL_POINTS = 72;
const TRAIL_STEP = 1 / 60;

const trailVertex = /* glsl */ `
  attribute float aAge;
  uniform float uSize;
  uniform float uScale;
  varying float vAge;
  void main() {
    vAge = aAge;
    vec4 mv = modelViewMatrix * vec4(position, 1.0);
    gl_PointSize = uSize * (1.0 - aAge * 0.88) * uScale / -mv.z;
    gl_Position = projectionMatrix * mv;
  }
`;

const trailFragment = /* glsl */ `
  uniform vec3 uColor;
  uniform float uBoost;
  uniform float uOpacity;
  varying float vAge;
  void main() {
    float d = length(gl_PointCoord - 0.5);
    float soft = smoothstep(0.5, 0.0, d);
    float fade = pow(1.0 - vAge, 1.7);
    gl_FragColor = vec4(uColor * uBoost, soft * fade * uOpacity);
  }
`;

function createTrail(color: number, size: number, boost: number, opacity: number) {
  const positions = new Float32Array(TRAIL_POINTS * 3);
  const ages = new Float32Array(TRAIL_POINTS);
  for (let i = 0; i < TRAIL_POINTS; i++) ages[i] = i / (TRAIL_POINTS - 1);

  const geometry = new THREE.BufferGeometry();
  geometry.setAttribute('position', new THREE.BufferAttribute(positions, 3));
  geometry.setAttribute('aAge', new THREE.BufferAttribute(ages, 1));

  const material = new THREE.ShaderMaterial({
    uniforms: {
      uColor: { value: new THREE.Color(color) },
      uSize: { value: size },
      uScale: { value: 800 },
      uBoost: { value: boost },
      uOpacity: { value: opacity },
    },
    vertexShader: trailVertex,
    fragmentShader: trailFragment,
    transparent: true,
    depthWrite: false,
    blending: THREE.AdditiveBlending,
  });

  const points = new THREE.Points(geometry, material);
  points.frustumCulled = false;

  let primed = false;
  let acc = 0;
  const tmp = new THREE.Vector3();

  return {
    points,
    material,
    geometry,
    update(dt: number, target: THREE.Object3D) {
      acc += dt;
      target.getWorldPosition(tmp);

      if (!primed) {
        for (let i = 0; i < TRAIL_POINTS; i++) tmp.toArray(positions, i * 3);
        primed = true;
      }

      let moved = false;
      while (acc >= TRAIL_STEP) {
        acc -= TRAIL_STEP;
        positions.copyWithin(3, 0, (TRAIL_POINTS - 1) * 3);
        tmp.toArray(positions, 0);
        moved = true;
      }
      if (moved) geometry.attributes.position.needsUpdate = true;
    },
  };
}

type Trail = ReturnType<typeof createTrail>;

/* ------------------------------------------------------------------ */
/*  Component                                                          */
/* ------------------------------------------------------------------ */

export default function ModelStage({
  src,
  variant,
  background,
  alt,
  lazy = false,
  onReady,
  onError,
}: ModelStageProps) {
  const hostRef = useRef<HTMLDivElement | null>(null);
  const onReadyRef = useRef(onReady);
  onReadyRef.current = onReady;
  const onErrorRef = useRef(onError);
  onErrorRef.current = onError;

  useEffect(() => {
    const host = hostRef.current;
    if (!host) return;

    const cfg = VARIANTS[variant];
    const reduced = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    const bgColor = new THREE.Color(background);

    let renderer: THREE.WebGLRenderer;
    try {
      renderer = new THREE.WebGLRenderer({
        antialias: false,
        powerPreference: 'high-performance',
      });
    } catch (error) {
      console.warn('[ModelStage] WebGL unavailable, showing the static fallback.', error);
      return;
    }

    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    renderer.setPixelRatio(dpr);
    renderer.setClearColor(bgColor, 1);
    renderer.toneMapping = THREE.ACESFilmicToneMapping;
    renderer.toneMappingExposure = cfg.exposure;

    const canvas = renderer.domElement;
    canvas.setAttribute('role', 'img');
    canvas.setAttribute('aria-label', alt);
    canvas.style.display = 'block';
    canvas.style.width = '100%';
    canvas.style.height = '100%';
    host.appendChild(canvas);

    const scene = new THREE.Scene();
    const camera = new THREE.PerspectiveCamera(cfg.fov, 1, 0.05, 200);
    const target = new THREE.Vector3(0, 0, 0);

    const pmrem = new THREE.PMREMGenerator(renderer);
    const envTexture = pmrem.fromScene(new RoomEnvironment(), 0.04).texture;

    // Post-processing: glow on the emissive parts of the models.
    const renderTarget = new THREE.WebGLRenderTarget(4, 4, {
      type: THREE.HalfFloatType,
      samples: 4,
    });
    const composer = new EffectComposer(renderer, renderTarget);
    composer.setPixelRatio(dpr);
    composer.addPass(new RenderPass(scene, camera));
    composer.addPass(
      new UnrealBloomPass(
        new THREE.Vector2(4, 4),
        cfg.bloom.strength,
        cfg.bloom.radius,
        cfg.bloom.threshold,
      ),
    );
    composer.addPass(new OutputPass());

    // Lights
    if (variant === 'shield') {
      const cyan = new THREE.DirectionalLight(0x4fd8ff, 1.4);
      cyan.position.set(4, 3, 5);
      const magenta = new THREE.DirectionalLight(0xff3fa4, 1.0);
      magenta.position.set(-5, 1, -3);
      scene.add(cyan, magenta);
    } else {
      const key = new THREE.DirectionalLight(0xffd8a0, 2.2);
      key.position.set(2, 3, 3);
      const rim = new THREE.DirectionalLight(0x8f7bff, 1.6);
      rim.position.set(-3, 2, -2);
      scene.add(key, rim);
    }

    if (cfg.fill > 0) scene.add(new THREE.HemisphereLight(0xbfefff, 0x0b2f3a, cfg.fill));

    /* ----------------------- state & helpers ----------------------- */

    let mixer: THREE.AnimationMixer | null = null;
    let loaded = false;
    let started = false;
    let visible = true;
    let disposed = false;
    let raf = 0;
    let time = 0;
    let distance = 10;
    let frameW = 4;
    let frameH = 4;
    let fogOn = cfg.fog;
    let modelSpan = 4; // longest side of the measured model, used to scale near/far/fog
    let pointerX = 0;
    let pointerY = 0;
    let smoothX = 0;
    let smoothY = 0;
    const timer = new THREE.Timer();
    const trails: { trail: Trail; node: THREE.Object3D }[] = [];

    const placeCamera = () => {
      const az = -smoothX * cfg.swing + Math.sin(time * cfg.idleSpeed) * cfg.idleSwing;
      const el = cfg.elevation + smoothY * 0.05;
      camera.position.set(
        target.x + distance * Math.sin(az) * Math.cos(el),
        target.y + distance * Math.sin(el),
        target.z + distance * Math.cos(az) * Math.cos(el),
      );
      camera.lookAt(target);
    };

    const fit = () => {
      const w = host.clientWidth;
      const h = host.clientHeight;
      if (!w || !h) return;

      renderer.setPixelRatio(dpr);
      renderer.setSize(w, h, false);
      composer.setPixelRatio(dpr);
      composer.setSize(w, h);

      camera.aspect = w / h;
      const halfFov = THREE.MathUtils.degToRad(cfg.fov / 2);
      const byHeight = frameH / 2 / Math.tan(halfFov);
      const byWidth = frameW / 2 / (Math.tan(halfFov) * camera.aspect);
      distance = Math.max(byHeight, byWidth);

      // Clip planes follow the model's size, so a model exported in huge or tiny
      // Blender units can never end up outside the camera's range.
      camera.near = Math.max(distance / 300, 0.005);
      camera.far = Math.max(200, distance * 12 + modelSpan * 20);
      camera.updateProjectionMatrix();

      // Fog also scales with the model, so it can only ever fade the far floor, never the model.
      if (fogOn) {
        scene.fog = new THREE.Fog(bgColor, distance + modelSpan * 0.9, distance + modelSpan * 5);
      }

      const pixelScale = (h * dpr) / (2 * Math.tan(halfFov));
      trails.forEach(({ trail }) => {
        trail.material.uniforms.uScale.value = pixelScale;
      });

      placeCamera();
      if (loaded && (reduced || !raf)) composer.render();
    };

    const onPointerMove = (event: PointerEvent) => {
      const rect = host.getBoundingClientRect();
      if (!rect.width || !rect.height) return;
      pointerX = THREE.MathUtils.clamp(((event.clientX - rect.left) / rect.width - 0.5) * 2, -1, 1);
      pointerY = THREE.MathUtils.clamp(((event.clientY - rect.top) / rect.height - 0.5) * 2, -1, 1);
    };

    const frame = () => {
      raf = requestAnimationFrame(frame);
      if (!visible || document.hidden) return;

      timer.update();
      const dt = Math.min(timer.getDelta(), 0.05);
      time += dt;

      mixer?.update(dt);
      trails.forEach(({ trail, node }) => trail.update(dt, node));

      smoothX += (pointerX - smoothX) * 0.05;
      smoothY += (pointerY - smoothY) * 0.05;
      placeCamera();
      composer.render();
    };

    /** True when the object, or any of its parents, matches the exclude pattern. */
    const isExcluded = (obj: THREE.Object3D) => {
      if (!cfg.exclude) return false;
      for (let o: THREE.Object3D | null = obj; o; o = o.parent) {
        if (cfg.exclude.test(o.name)) return true;
      }
      return false;
    };

    /** Measure the model over its whole animation loop so the camera always frames it. */
    const measure = (root: THREE.Object3D) => {
      const box = new THREE.Box3();
      const part = new THREE.Box3();
      const times = mixer && !reduced ? [0, 1, 2, 3, 4, 5, 6, 7, 8, 9] : [cfg.stillTime];

      times.forEach((t) => {
        mixer?.setTime(t);
        root.updateMatrixWorld(true);
        root.traverse((obj) => {
          const mesh = obj as THREE.Mesh;
          if (!mesh.isMesh || !obj.visible) return;
          if (isExcluded(obj)) return;
          part.setFromObject(mesh);
          if (!part.isEmpty()) box.union(part);
        });
      });

      mixer?.setTime(reduced ? cfg.stillTime : 0);
      root.updateMatrixWorld(true);

      if (box.isEmpty()) box.setFromObject(root);
      return box;
    };

    /** Renders a frame and reads it back: is the model really on screen, and is it lit? */
    const inspectFrame = (root: THREE.Object3D) => {
      // Judge the model itself, not the floor or halo around it.
      const hidden: THREE.Object3D[] = [];
      root.traverse((obj) => {
        if (obj.visible && isExcluded(obj)) {
          hidden.push(obj);
          obj.visible = false;
        }
      });

      composer.render();

      let state: 'ok' | 'dark' | 'invisible' = 'ok';
      let diffShare = 1;
      let litRatio = 1;

      const gl = renderer.getContext();
      const w = gl.drawingBufferWidth;
      const h = gl.drawingBufferHeight;
      if (w && h) {
        const px = new Uint8Array(w * h * 4);
        gl.readPixels(0, 0, w, h, gl.RGBA, gl.UNSIGNED_BYTE, px);

        // Top-left pixel is empty background: use it as the reference colour.
        const ref = (h - 1) * w * 4;
        const r0 = px[ref];
        const g0 = px[ref + 1];
        const b0 = px[ref + 2];

        let total = 0;
        let diff = 0;
        let lit = 0;
        for (let y = 0; y < h; y += 4) {
          for (let x = 0; x < w; x += 4) {
            const i = (y * w + x) * 4;
            total++;
            const delta = Math.abs(px[i] - r0) + Math.abs(px[i + 1] - g0) + Math.abs(px[i + 2] - b0);
            if (delta > 36) {
              diff++;
              if (Math.max(px[i], px[i + 1], px[i + 2]) > 90) lit++;
            }
          }
        }
        diffShare = total ? diff / total : 0;
        litRatio = diff ? lit / diff : 0;
        if (diffShare < 0.002) state = 'invisible';
        else if (litRatio < 0.05) state = 'dark';
      }

      hidden.forEach((obj) => {
        obj.visible = true;
      });
      return { state, diffShare: +diffShare.toFixed(4), litRatio: +litRatio.toFixed(3) };
    };

    /** If the model renders invisible or too dark, fix it step by step and say what was done. */
    const ensureVisible = (root: THREE.Object3D) => {
      let report = inspectFrame(root);
      console.info(`[ModelStage] ${variant} visibility check`, report);
      // Variants with autoRescue off keep exactly the look configured in VARIANTS.
      if (report.state === 'ok' || !cfg.autoRescue) {
        composer.render();
        return;
      }

      const meshes: THREE.Mesh[] = [];
      root.traverse((obj) => {
        if ((obj as THREE.Mesh).isMesh) meshes.push(obj as THREE.Mesh);
      });
      const standards = new Set<THREE.MeshStandardMaterial>();
      meshes.forEach((mesh) => {
        const list = Array.isArray(mesh.material) ? mesh.material : [mesh.material];
        list.forEach((mat) => {
          if ((mat as THREE.MeshStandardMaterial).isMeshStandardMaterial) {
            standards.add(mat as THREE.MeshStandardMaterial);
          }
        });
      });

      const brighten = () => {
        renderer.toneMappingExposure *= 1.5;
        standards.forEach((mat) => {
          mat.envMapIntensity *= 2;
        });
      };

      const steps: [string, () => void][] = [];
      if (report.state === 'invisible') {
        steps.push([
          'fog off, floor/halo hidden',
          () => {
            fogOn = false;
            scene.fog = null;
            meshes.forEach((mesh) => {
              if (isExcluded(mesh)) mesh.visible = false;
            });
          },
        ]);
      }
      steps.push(['brighter exposure and reflections', brighten]);
      steps.push(['brighter exposure and reflections (again)', brighten]);
      if (report.state === 'invisible') {
        steps.push([
          'plain teal metal material',
          () => {
            const rescue = new THREE.MeshStandardMaterial({
              color: 0x2fd6bb,
              metalness: 0.55,
              roughness: 0.35,
              emissive: 0x0b4f48,
              emissiveIntensity: 0.8,
              envMap: envTexture,
              envMapIntensity: 1.6,
              side: THREE.DoubleSide,
            });
            meshes.forEach((mesh) => {
              if (!isExcluded(mesh)) mesh.material = rescue;
            });
          },
        ]);
      }

      for (const [label, apply] of steps) {
        apply();
        report = inspectFrame(root);
        console.warn(`[ModelStage] ${variant} was ${report.state === 'ok' ? 'rescued' : 'still ' + report.state} after: ${label}`, report);
        if (report.state === 'ok') break;
      }

      if (report.state === 'invisible') {
        console.error(
          `[ModelStage] ${variant}: nothing of the model is on screen even with a plain material. ` +
            'The meshes are probably missing from the exported GLB (check Blender export: Selected Objects, Visible Objects, modifiers applied).',
        );
      }
      composer.render();
    };

    /* --------------------------- loading --------------------------- */

    const draco = new DRACOLoader();
    draco.setDecoderPath('https://www.gstatic.com/draco/versioned/decoders/1.5.7/');
    const loader = new GLTFLoader();
    loader.setDRACOLoader(draco);
    loader.setMeshoptDecoder(MeshoptDecoder);

    const init = async () => {
      if (started) return;
      started = true;

      try {
        const gltf = await loader.loadAsync(src);
        if (disposed) return;

        const root = gltf.scene;
        const scaled = new Set<THREE.Material>();
        const tweaked: THREE.MeshStandardMaterial[] = [];

        // Physical -> plain standard material (one replacement per original, so sharing is kept).
        const swapped = new Map<THREE.Material, THREE.Material>();
        const simplify = (m: THREE.Material): THREE.Material => {
          const phys = m as THREE.MeshPhysicalMaterial;
          if (!phys.isMeshPhysicalMaterial) return m;
          let out = swapped.get(m);
          if (!out) {
            out = new THREE.MeshStandardMaterial({
              name: phys.name,
              color: phys.color,
              metalness: phys.metalness,
              roughness: phys.roughness,
              emissive: phys.emissive,
              emissiveIntensity: phys.emissiveIntensity,
              map: phys.map,
              normalMap: phys.normalMap,
              emissiveMap: phys.emissiveMap,
              transparent: phys.transparent,
              opacity: phys.opacity,
              depthWrite: phys.depthWrite,
              side: phys.side,
            });
            swapped.set(m, out);
          }
          return out;
        };

        // Blender can export its own lights and cameras. Their units are wildly different
        // from three.js and can wash the whole scene out, so the page's lights are the only ones used.
        const strays: THREE.Object3D[] = [];
        root.traverse((obj) => {
          if ((obj as THREE.Light).isLight || (obj as THREE.Camera).isCamera) strays.push(obj);
        });
        strays.forEach((obj) => obj.removeFromParent());

        root.traverse((obj) => {
          if (cfg.hideStaticTrails && obj.name.startsWith('Trail_')) obj.visible = false;

          const mesh = obj as THREE.Mesh;
          if (!mesh.isMesh) return;

          // Animated parts can leave their original bounds; never let three.js cull them.
          mesh.frustumCulled = false;

          if (cfg.simplifyMaterials) {
            mesh.material = Array.isArray(mesh.material)
              ? mesh.material.map(simplify)
              : simplify(mesh.material);
          }

          const mats = Array.isArray(mesh.material) ? mesh.material : [mesh.material];
          mats.forEach((mat) => {
            const standard = mat as THREE.MeshStandardMaterial;
            if (!standard.isMeshStandardMaterial) return;

            standard.envMap = envTexture;
            // The studio floor is a mirror; keep its reflections dark.
            standard.envMapIntensity = /floor/i.test(standard.name) ? 0.1 : cfg.envIntensity;

            if (!scaled.has(standard)) {
              scaled.add(standard);

              // Diagnostic: shows what the GLB's materials really contain.
              console.info(`[ModelStage] ${variant} material "${standard.name}"`, {
                emissiveIntensity: standard.emissiveIntensity,
                emissive: standard.emissive.getHexString(),
                hasEmissiveMap: !!standard.emissiveMap,
                color: standard.color.getHexString(),
                transmission: (standard as THREE.MeshPhysicalMaterial).transmission,
                transparent: standard.transparent,
                opacity: standard.opacity,
              });

              if (cfg.emissiveOverride !== null) {
                standard.emissiveIntensity = cfg.emissiveOverride;
              } else if (cfg.emissiveScale !== 1) {
                standard.emissiveIntensity *= cfg.emissiveScale;
              }
              if (cfg.emissiveMax > 0) {
                standard.emissiveIntensity = Math.min(standard.emissiveIntensity, cfg.emissiveMax);
              }

              const rule = cfg.overrides.find((r) => r.match.test(standard.name));
              if (rule) {
                if (rule.color !== undefined) standard.color.set(rule.color);
                if (rule.metalness !== undefined) standard.metalness = rule.metalness;
                if (rule.roughness !== undefined) standard.roughness = rule.roughness;
                if (rule.emissiveIntensity !== undefined) {
                  standard.emissiveIntensity = rule.emissiveIntensity;
                }
                if (rule.opacity !== undefined) {
                  standard.transparent = true;
                  standard.opacity = rule.opacity;
                  standard.depthWrite = false;
                  tweaked.push(standard);
                }
              }
              const physical = standard as THREE.MeshPhysicalMaterial;
              if (cfg.doubleSided && !standard.transparent && !physical.transmission) {
                standard.side = THREE.DoubleSide;
              }
            }
            standard.needsUpdate = true;
          });
        });

        scene.add(root);

        // Live tuner for the browser console, e.g. __shield.emissive(0.3). Remove when done tuning.
        if (variant === 'shield') {
          (window as any).__shield = {
            emissive: (v: number) =>
              scaled.forEach((m) => ((m as THREE.MeshStandardMaterial).emissiveIntensity = v)),
            exposure: (v: number) => (renderer.toneMappingExposure = v),
            env: (v: number) =>
              scaled.forEach((m) => ((m as THREE.MeshStandardMaterial).envMapIntensity = v)),
            // Opacity of the dome and beam (the materials listed in `overrides`). 0 = hidden, 1 = solid.
            dome: (v: number) =>
              tweaked.forEach((m) => {
                m.opacity = v;
                m.transparent = v < 1;
                m.depthWrite = v >= 1;
                m.needsUpdate = true;
              }),
          };
          console.info(`[ModelStage] shield override materials applied: ${tweaked.length}`);
        }

        // Play EVERY animation in the file.
        if (gltf.animations.length) {
          const m = new THREE.AnimationMixer(root);
          mixer = m;
          gltf.animations.forEach((clip) => m.clipAction(clip).play());
        }

        // Orbs: a soft warm light that travels with each one, plus a live trail.
        if (cfg.orbLights) {
          const orbColors: Record<string, number> = {
            Orb_Gold_A: 0xffc233,
            Orb_Gold_B: 0xff9d14,
          };
          Object.entries(orbColors).forEach(([name, color]) => {
            const node = root.getObjectByName(name);
            if (!node) return;

            node.add(new THREE.PointLight(color, cfg.orbLightIntensity, 1.6, 2));

            if (!reduced) {
              const trail = createTrail(color, cfg.trailSize, cfg.trailBoost, cfg.trailOpacity);
              scene.add(trail.points);
              trails.push({ trail, node });
            }
          });
        }

        // Auto-frame from the real model size.
        const box = measure(root);
        const size = box.getSize(new THREE.Vector3());
        const center = box.getCenter(new THREE.Vector3());
        const sane =
          [size.x, size.y, size.z, center.x, center.y, center.z].every(Number.isFinite) &&
          size.lengthSq() > 0;

        if (sane) {
          target.copy(center);
          frameW = Math.max(size.x, size.z * 0.7, 0.01) * cfg.pad;
          frameH = Math.max(size.y, size.x * 0.5, 0.01) * cfg.pad;
          modelSpan = Math.max(size.x, size.y, size.z);
        } else {
          console.warn(`[ModelStage] ${variant}: could not measure the model, using defaults.`);
        }

        console.info(`[ModelStage] ${variant} loaded`, {
          size: size.toArray().map((n) => +n.toFixed(2)),
          center: center.toArray().map((n) => +n.toFixed(2)),
          animations: gltf.animations.length,
          removedLightsOrCameras: strays.length,
        });

        loaded = true;
        fit();
        ensureVisible(root);
        onReadyRef.current?.();

        if (!reduced) {
          timer.reset();
          frame();
        }
      } catch (error) {
        console.error(`[ModelStage] Could not load 3D model: ${src}`, error);
        onErrorRef.current?.(error instanceof Error ? error.message : String(error));
      }
    };

    /* --------------------------- lifecycle ------------------------- */

    // Load straight away, unless the caller asked for lazy loading.
    let observer: IntersectionObserver | null = null;
    if (lazy) {
      visible = false;
      observer = new IntersectionObserver(
        (entries) => {
          entries.forEach((entry) => {
            visible = entry.isIntersecting;
            if (visible) void init();
          });
        },
        { rootMargin: '300px' },
      );
      observer.observe(host);
    } else {
      void init();
      // Pause rendering while offscreen, but never block the first load.
      observer = new IntersectionObserver((entries) => {
        entries.forEach((entry) => {
          visible = entry.isIntersecting;
        });
      });
      observer.observe(host);
    }

    const resizeObserver = new ResizeObserver(() => fit());
    resizeObserver.observe(host);
    window.addEventListener('pointermove', onPointerMove, { passive: true });

    fit();

    return () => {
      disposed = true;
      cancelAnimationFrame(raf);
      observer?.disconnect();
      resizeObserver.disconnect();
      window.removeEventListener('pointermove', onPointerMove);

      scene.traverse((obj) => {
        const mesh = obj as THREE.Mesh;
        if (mesh.geometry) mesh.geometry.dispose();
      });
      trails.forEach(({ trail }) => {
        trail.geometry.dispose();
        trail.material.dispose();
      });
      mixer?.stopAllAction();
      envTexture.dispose();
      pmrem.dispose();
      draco.dispose();
      composer.dispose();
      renderer.dispose();
      if (canvas.parentElement === host) host.removeChild(canvas);
    };
  }, [src, variant, background, alt, lazy]);

  return <div ref={hostRef} className="ofa-stage-canvas" />;
}

/* ================================================================== */
/*  ModelViewer — lightweight viewer for the dashboard GLBs            */
/*  (transparent background, plays every baked animation, pointer      */
/*  parallax). Added below; everything above is the original           */
/*  ModelStage, unchanged.                                             */
/*                                                                     */
/*  Usage:  import ModelStage, { ModelViewer } from './ModelStage';    */
/* ================================================================== */

type ViewerVec3 = [number, number, number];

export interface ModelViewerProps {
  /** Public URL of the .glb, e.g. "/models/u_ofa_tablet.glb" */
  src: string;
  /** Accessible description of the 3D scene */
  label: string;
  /** Base rotation of the model in DEGREES [x, y, z] */
  rotation?: ViewerVec3;
  /** >1 = closer / bigger, <1 = further / smaller */
  zoom?: number;
  /** How far the model leans toward the pointer (radians) */
  tilt?: number;
  /** Extra continuous spin around Y in radians/second (0 = none) */
  spin?: number;
  /** Tone-mapping exposure (brightness) */
  exposure?: number;
  /** Colour of the rim light */
  rim?: number;
  className?: string;
  /** Shown if WebGL is unavailable or the model fails to load */
  fallback?: ReactNode;
}

type ViewerStatus = 'loading' | 'ready' | 'error';

const viewerRad = (deg: number) => (deg * Math.PI) / 180;

function disposeViewerTree(root: THREE.Object3D) {
  root.traverse((obj) => {
    const mesh = obj as THREE.Mesh;
    if (!mesh.isMesh) return;

    mesh.geometry?.dispose();

    const materials = Array.isArray(mesh.material) ? mesh.material : [mesh.material];

    materials.forEach((material) => {
      if (!material) return;
      Object.values(material).forEach((value) => {
        if (value && (value as THREE.Texture).isTexture) {
          (value as THREE.Texture).dispose();
        }
      });
      material.dispose();
    });
  });
}

export function ModelViewer({
  src,
  label,
  rotation = [0, 0, 0],
  zoom = 1,
  tilt = 0.35,
  spin = 0,
  exposure = 1.15,
  rim = 0x16f5d0,
  className = '',
  fallback = null,
}: ModelViewerProps) {
  const hostRef = useRef<HTMLDivElement>(null);
  const [status, setStatus] = useState<ViewerStatus>('loading');

  const [rx, ry, rz] = rotation;

  useEffect(() => {
    const host = hostRef.current;
    if (!host) return;

    let renderer: THREE.WebGLRenderer;

    try {
      renderer = new THREE.WebGLRenderer({
        antialias: true,
        alpha: true,
        powerPreference: 'high-performance',
      });
    } catch {
      setStatus('error');
      return;
    }

    setStatus('loading');

    const reducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;

    renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
    renderer.outputColorSpace = THREE.SRGBColorSpace;
    renderer.toneMapping = THREE.ACESFilmicToneMapping;
    renderer.toneMappingExposure = exposure;
    renderer.domElement.style.cssText =
      'position:absolute;inset:0;width:100%;height:100%;display:block;';
    host.appendChild(renderer.domElement);

    /* ---------- scene, light, camera ---------- */
    const scene = new THREE.Scene();

    const pmrem = new THREE.PMREMGenerator(renderer);
    const envTexture = pmrem.fromScene(new RoomEnvironment(), 0.04).texture;
    scene.environment = envTexture;

    const key = new THREE.DirectionalLight(0xffffff, 1.3);
    key.position.set(3, 4, 5);
    const rimLight = new THREE.DirectionalLight(rim, 2.4);
    rimLight.position.set(-4, 2, -3);
    scene.add(key, rimLight);

    const camera = new THREE.PerspectiveCamera(30, 1, 0.01, 100);

    const tiltGroup = new THREE.Group(); // pointer parallax
    const pivot = new THREE.Group(); // base rotation + optional spin
    tiltGroup.add(pivot);
    scene.add(tiltGroup);

    pivot.rotation.set(viewerRad(rx), viewerRad(ry), viewerRad(rz));

    /* ---------- sizing ---------- */
    const fit = () => {
      const width = Math.max(host.clientWidth, 1);
      const height = Math.max(host.clientHeight, 1);
      renderer.setSize(width, height, false);
      camera.aspect = width / height;

      // The model is normalised to a bounding-sphere radius of 1, so we only
      // need a distance that fits that sphere in the tighter of the two FOVs.
      const fovV = viewerRad(camera.fov);
      const fovH = 2 * Math.atan(Math.tan(fovV / 2) * camera.aspect);
      const distance = 1 / Math.sin(Math.min(fovV, fovH) / 2) / zoom;

      camera.position.set(0, 0, distance);
      camera.updateProjectionMatrix();
    };

    fit();

    /* ---------- loading ---------- */
    let disposed = false;
    let mixer: THREE.AnimationMixer | undefined;
    let loadedModel: THREE.Object3D | undefined;

    new GLTFLoader().load(
      src,
      (gltf) => {
        if (disposed) {
          disposeViewerTree(gltf.scene);
          return;
        }

        const model = gltf.scene;
        loadedModel = model;

        // Centre on the bounding sphere and normalise its radius to 1
        const sphere = new THREE.Box3()
          .setFromObject(model)
          .getBoundingSphere(new THREE.Sphere());

        model.position.sub(sphere.center);
        pivot.scale.setScalar(1 / Math.max(sphere.radius, 1e-6));
        pivot.add(model);

        // Play every animation baked into the file (spinning rings, scan
        // beams, status LEDs, activity bars...)
        if (gltf.animations.length) {
          mixer = new THREE.AnimationMixer(model);
          gltf.animations.forEach((clip) => mixer!.clipAction(clip).play());
          if (reducedMotion) mixer.setTime(1.2);
        }

        setStatus('ready');
        renderer.render(scene, camera);
      },
      undefined,
      (error) => {
        console.error(`Unable to load 3D model ${src}:`, error);
        if (!disposed) setStatus('error');
      },
    );

    /* ---------- pointer parallax ---------- */
    const target = { x: 0, y: 0 };

    const onPointerMove = (event: PointerEvent) => {
      const nx = (event.clientX / window.innerWidth) * 2 - 1;
      const ny = (event.clientY / window.innerHeight) * 2 - 1;
      target.y = THREE.MathUtils.clamp(nx, -1, 1) * tilt;
      target.x = THREE.MathUtils.clamp(ny, -1, 1) * tilt * 0.6;
    };

    if (!reducedMotion) {
      window.addEventListener('pointermove', onPointerMove, { passive: true });
    }

    /* ---------- render loop (paused when off-screen / tab hidden) ---------- */
    const clock = new THREE.Clock();
    let frameId = 0;
    let running = false;
    let visible = true;

    const tick = () => {
      frameId = requestAnimationFrame(tick);

      const delta = Math.min(clock.getDelta(), 0.05);
      mixer?.update(delta);

      if (spin) pivot.rotation.y += spin * delta;

      tiltGroup.rotation.x += (target.x - tiltGroup.rotation.x) * 0.06;
      tiltGroup.rotation.y += (target.y - tiltGroup.rotation.y) * 0.06;

      renderer.render(scene, camera);
    };

    const start = () => {
      if (reducedMotion || running || !visible || document.hidden) return;
      running = true;
      clock.getDelta();
      frameId = requestAnimationFrame(tick);
    };

    const stop = () => {
      running = false;
      cancelAnimationFrame(frameId);
    };

    const intersection = new IntersectionObserver(([entry]) => {
      visible = entry.isIntersecting;
      if (visible) start();
      else stop();
    });
    intersection.observe(host);

    const onVisibility = () => (document.hidden ? stop() : start());
    document.addEventListener('visibilitychange', onVisibility);

    const resizeObserver = new ResizeObserver(() => {
      fit();
      if (!running) renderer.render(scene, camera);
    });
    resizeObserver.observe(host);

    start();

    /* ---------- cleanup ---------- */
    return () => {
      disposed = true;
      stop();
      intersection.disconnect();
      resizeObserver.disconnect();
      document.removeEventListener('visibilitychange', onVisibility);
      window.removeEventListener('pointermove', onPointerMove);

      mixer?.stopAllAction();
      if (loadedModel) disposeViewerTree(loadedModel);

      envTexture.dispose();
      pmrem.dispose();
      renderer.dispose();
      renderer.forceContextLoss();
      renderer.domElement.remove();
    };
  }, [src, rx, ry, rz, zoom, tilt, spin, exposure, rim]);

  return (
    <div
      ref={hostRef}
      className={`ud-model ${className}`}
      data-status={status}
      role="img"
      aria-label={label}
      style={{ position: 'relative', width: '100%', height: '100%' }}
    >
      {status !== 'ready' && (
        <div className="ud-model-status" aria-hidden="true">
          {status === 'error' ? fallback : <span className="ud-model-pulse" />}
        </div>
      )}
    </div>
  );
}