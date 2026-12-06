import { downloadTextFile } from "../../shared/api/client";

type NotifyFn = (tone: "success" | "info" | "warning" | "error", title: string, detail?: string) => void;

export function exportTopologySvg(svgEl: SVGSVGElement | null, onNotify?: NotifyFn) {
  if (!svgEl) return;
  const serializer = new XMLSerializer();
  const svgStr = serializer.serializeToString(svgEl);
  downloadTextFile("netvolt-topology.svg", svgStr, "image/svg+xml;charset=utf-8");
  onNotify?.("success", "Topology SVG exported");
}

export function exportTopologyPng(svgEl: SVGSVGElement | null, onNotify?: NotifyFn) {
  if (!svgEl) return;
  const serializer = new XMLSerializer();
  const svgStr = serializer.serializeToString(svgEl);
  const img = new Image();
  const svgBlob = new Blob([svgStr], { type: "image/svg+xml;charset=utf-8" });
  const url = URL.createObjectURL(svgBlob);

  img.onload = () => {
    try {
      const canvas = document.createElement("canvas");
      canvas.width = 1600;
      canvas.height = 992;
      const ctx = canvas.getContext("2d");
      if (ctx) {
        ctx.fillStyle = "#07111F";
        ctx.fillRect(0, 0, canvas.width, canvas.height);
        ctx.drawImage(img, 0, 0, canvas.width, canvas.height);
        canvas.toBlob((blob) => {
          if (blob) {
            const dlUrl = URL.createObjectURL(blob);
            const a = document.createElement("a");
            a.href = dlUrl;
            a.download = "netvolt-topology.png";
            a.click();
            setTimeout(() => URL.revokeObjectURL(dlUrl), 1000);
            onNotify?.("success", "Topology PNG exported");
          } else {
            onNotify?.("error", "Topology PNG export failed", "Canvas encoder returned empty blob");
          }
        }, "image/png");
      }
    } finally {
      URL.revokeObjectURL(url);
    }
  };

  img.onerror = () => {
    URL.revokeObjectURL(url);
    onNotify?.("error", "Topology PNG export failed", "Unable to rasterize topology SVG");
  };

  img.src = url;
}

export function exportTopologyPdfPrint(
  svgEl: SVGSVGElement | null,
  nodeCount: number,
  linkCount: number,
  onNotify?: NotifyFn
) {
  const iframe = document.createElement("iframe");
  iframe.setAttribute("aria-hidden", "true");
  iframe.src = "about:blank";
  iframe.style.position = "fixed";
  iframe.style.right = "0";
  iframe.style.bottom = "0";
  iframe.style.width = "0";
  iframe.style.height = "0";
  iframe.style.border = "0";
  document.body.appendChild(iframe);

  const doc = iframe.contentWindow?.document;
  if (doc && doc.head && doc.body) {
    doc.title = "NetVOLT Topology Export";

    const style = doc.createElement("style");
    style.textContent =
      "body{font-family:system-ui,sans-serif;padding:24px;color:#0f172a}h1{font-size:18px;margin:0 0 6px}p{font-size:12px;color:#475569;margin:0 0 16px}.frame{background:#07111F;border-radius:12px;padding:12px}svg{width:100%;height:auto}";
    doc.head.appendChild(style);

    const heading = doc.createElement("h1");
    heading.textContent = "NetVOLT Network Topology Snapshot";

    const summary = doc.createElement("p");
    summary.textContent = `Nodes: ${nodeCount} · Links: ${linkCount} · Exported ${new Date().toLocaleString()}`;

    const frame = doc.createElement("div");
    frame.className = "frame";
    if (svgEl) {
      frame.appendChild(doc.importNode(svgEl, true));
    }

    doc.body.appendChild(heading);
    doc.body.appendChild(summary);
    doc.body.appendChild(frame);

    iframe.contentWindow?.focus();
    iframe.contentWindow?.print();
    onNotify?.("info", "Print / Save as PDF dialog opened");
  }

  window.setTimeout(() => {
    iframe.remove();
  }, 1500);
}
