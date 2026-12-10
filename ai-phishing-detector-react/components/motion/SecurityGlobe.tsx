import React, { useEffect, useRef, useState } from 'react';
import * as THREE from 'three';

interface SecurityGlobeProps {
  active?: boolean;
  className?: string;
}

function latLonToVec3(latDeg: number, lonDeg: number, radius: number): THREE.Vector3 {
  const phi = (90 - latDeg) * (Math.PI / 180);
  const theta = (lonDeg + 180) * (Math.PI / 180);
  return new THREE.Vector3(
    -(radius * Math.sin(phi) * Math.cos(theta)),
    radius * Math.cos(phi),
    radius * Math.sin(phi) * Math.sin(theta),
  );
}

const NETWORK_LINKS: Array<[[number, number], [number, number]]> = [
  [[37.77, -122.41], [51.5, -0.12]],   // North America <-> Europe
  [[51.5, -0.12], [28.61, 77.2]],      // Europe <-> South Asia
  [[28.61, 77.2], [35.67, 139.65]],    // South Asia <-> East Asia
  [[40.71, -74.0], [-23.55, -46.63]],  // North America <-> South America
  [[1.35, 103.82], [-33.86, 151.2]],   // Southeast Asia <-> Oceania
  [[50.11, 8.68], [1.35, 103.82]],     // Central Europe <-> Singapore
];

export const SecurityGlobe: React.FC<SecurityGlobeProps> = ({ active = true, className = '' }) => {
  const containerRef = useRef<HTMLDivElement>(null);
  const [fallback, setFallback] = useState(false);

  useEffect(() => {
    const container = containerRef.current;
    if (!container) return;

    const reducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    let renderer: THREE.WebGLRenderer | null = null;
    let rafId = 0;

    try {
      const width = container.clientWidth || 260;
      const height = container.clientHeight || 220;

      const scene = new THREE.Scene();
      const camera = new THREE.PerspectiveCamera(42, width / height, 0.1, 100);
      camera.position.z = 3.25;

      renderer = new THREE.WebGLRenderer({ alpha: true, antialias: true, powerPreference: 'low-power' });
      renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 1.75));
      renderer.setSize(width, height);
      container.innerHTML = '';
      container.appendChild(renderer.domElement);

      const globeGroup = new THREE.Group();
      scene.add(globeGroup);

      const radius = 1.05;
      const isLight = document.documentElement.dataset.theme === 'light';
      const primaryColor = isLight ? 0x4338a8 : 0x4ade80;
      const gridColor = isLight ? 0x6366f1 : 0x2d4a38;
      const arcColor = isLight ? 0x3b82f6 : 0x60a5fa;

      // Subtle wireframe sphere
      const sphereGeo = new THREE.SphereGeometry(radius, 22, 16);
      const wireMat = new THREE.MeshBasicMaterial({
        color: gridColor,
        wireframe: true,
        transparent: true,
        opacity: isLight ? 0.35 : 0.42,
      });
      const wireMesh = new THREE.Mesh(sphereGeo, wireMat);
      globeGroup.add(wireMesh);

      // Surface point lattice
      const dotGeo = new THREE.BufferGeometry();
      const dotPositions: number[] = [];
      for (let lat = -70; lat <= 70; lat += 14) {
        const step = Math.max(15, Math.round(18 / Math.max(0.25, Math.cos((lat * Math.PI) / 180))));
        for (let lon = -180; lon < 180; lon += step) {
          const v = latLonToVec3(lat, lon, radius + 0.008);
          dotPositions.push(v.x, v.y, v.z);
        }
      }
      dotGeo.setAttribute('position', new THREE.Float32BufferAttribute(dotPositions, 3));
      const dotMat = new THREE.PointsMaterial({
        color: primaryColor,
        size: 0.025,
        transparent: true,
        opacity: 0.72,
      });
      const dotCloud = new THREE.Points(dotGeo, dotMat);
      globeGroup.add(dotCloud);

      // Network connection arcs & endpoint nodes
      const disposables: Array<{ dispose: () => void }> = [sphereGeo, wireMat, dotGeo, dotMat];
      const nodeGeo = new THREE.SphereGeometry(0.026, 8, 8);
      const nodeMat = new THREE.MeshBasicMaterial({ color: primaryColor });
      disposables.push(nodeGeo, nodeMat);

      for (const [startCoord, endCoord] of NETWORK_LINKS) {
        const start = latLonToVec3(startCoord[0], startCoord[1], radius + 0.01);
        const end = latLonToVec3(endCoord[0], endCoord[1], radius + 0.01);
        const mid = start.clone().add(end).multiplyScalar(0.5);
        mid.normalize().multiplyScalar(radius + 0.34);

        const curve = new THREE.QuadraticBezierCurve3(start, mid, end);
        const arcGeo = new THREE.BufferGeometry().setFromPoints(curve.getPoints(28));
        const arcMat = new THREE.LineBasicMaterial({
          color: arcColor,
          transparent: true,
          opacity: active ? 0.65 : 0.3,
        });
        disposables.push(arcGeo, arcMat);
        globeGroup.add(new THREE.Line(arcGeo, arcMat));

        const n1 = new THREE.Mesh(nodeGeo, nodeMat);
        n1.position.copy(start);
        const n2 = new THREE.Mesh(nodeGeo, nodeMat);
        n2.position.copy(end);
        globeGroup.add(n1, n2);
      }

      // Outer subtle atmospheric ring
      const ringGeo = new THREE.RingGeometry(radius * 1.16, radius * 1.175, 64);
      const ringMat = new THREE.MeshBasicMaterial({
        color: primaryColor,
        side: THREE.DoubleSide,
        transparent: true,
        opacity: 0.18,
      });
      disposables.push(ringGeo, ringMat);
      const ring = new THREE.Mesh(ringGeo, ringMat);
      ring.rotation.x = Math.PI * 0.38;
      ring.rotation.y = Math.PI * 0.12;
      globeGroup.add(ring);

      let targetRotX = 0.24;
      let pointerOffsetY = 0;

      const onPointerMove = (e: PointerEvent) => {
        const rect = container.getBoundingClientRect();
        const nx = ((e.clientX - rect.left) / Math.max(1, rect.width)) * 2 - 1;
        const ny = ((e.clientY - rect.top) / Math.max(1, rect.height)) * 2 - 1;
        targetRotX = 0.24 + ny * 0.2;
        pointerOffsetY = nx * 0.25;
      };

      const resizeObserver = new ResizeObserver((entries) => {
        const entry = entries[0];
        if (!entry || !renderer) return;
        const w = Math.max(160, entry.contentRect.width);
        const h = Math.max(160, entry.contentRect.height);
        camera.aspect = w / h;
        camera.updateProjectionMatrix();
        renderer.setSize(w, h);
      });
      resizeObserver.observe(container);
      container.addEventListener('pointermove', onPointerMove, { passive: true });

      const renderScene = () => {
        if (!renderer) return;
        if (!reducedMotion && !document.hidden) {
          globeGroup.rotation.y += 0.0032;
          globeGroup.rotation.x += (targetRotX - globeGroup.rotation.x) * 0.05;
          globeGroup.rotation.z += (pointerOffsetY * 0.12 - globeGroup.rotation.z) * 0.05;
        }
        renderer.render(scene, camera);
        if (!reducedMotion) {
          rafId = window.requestAnimationFrame(renderScene);
        }
      };

      globeGroup.rotation.x = 0.24;
      globeGroup.rotation.y = -0.4;
      renderScene();

      return () => {
        if (rafId) window.cancelAnimationFrame(rafId);
        resizeObserver.disconnect();
        container.removeEventListener('pointermove', onPointerMove);
        disposables.forEach((d) => d.dispose());
        renderer?.dispose();
        container.innerHTML = '';
      };
    } catch {
      setFallback(true);
      renderer?.dispose();
    }
  }, [active]);

  if (fallback) {
    return (
      <div className={`flex items-center justify-center ${className}`} aria-hidden="true">
        <svg viewBox="0 0 160 160" className="h-40 w-40 text-emerald-400/70">
          <circle cx="80" cy="80" r="62" fill="none" stroke="currentColor" strokeWidth="1.2" strokeDasharray="4 4" />
          <ellipse cx="80" cy="80" rx="30" ry="62" fill="none" stroke="currentColor" strokeWidth="1" />
          <line x1="18" y1="80" x2="142" y2="80" stroke="currentColor" strokeWidth="1" />
          <line x1="28" y1="50" x2="132" y2="50" stroke="currentColor" strokeWidth="0.8" />
          <line x1="28" y1="110" x2="132" y2="110" stroke="currentColor" strokeWidth="0.8" />
        </svg>
      </div>
    );
  }

  return (
    <div
      ref={containerRef}
      aria-label="Interactive 3D security telemetry globe"
      className={`w-full h-52 cursor-grab active:cursor-grabbing ${className}`}
    />
  );
};
