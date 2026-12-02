import express from "express";
import { createServer as createViteServer } from "vite";
import fs from "fs";
import path from "path";
import { GoogleGenAI } from "@google/genai";
import dotenv from "dotenv";
import { store } from "./server/store.js";
import {
  cancelScan,
  getScannerCapabilities,
  mergeDeviceRecord,
  startRealScan,
} from "./server/scanManager.js";
import { getLocalInterfaces } from "./server/scanners/arpScanner.js";
import { expandTarget } from "./server/ipRange.js";
import { PYTHON_LOCAL_AGENT_SCRIPT } from "./shared/agentScript.js";
import { buildZipArchive, ZipInputFile } from "./server/zipBuilder.js";
import { Device, ScanMethod, ScanTask, Subnet } from "./server/types.js";

dotenv.config();

const app = express();
app.use(express.json());

function getAiClient(): GoogleGenAI {
  return new GoogleGenAI({
    apiKey: process.env.GEMINI_API_KEY || "",
    httpOptions: {
      headers: {
        "User-Agent": "aistudio-build",
      },
    },
  });
}

// Capabilities & Local Interfaces
app.get("/api/capabilities", async (_req, res) => {
  try {
    const capabilities = await getScannerCapabilities();
    res.json({ capabilities });
  } catch (err: any) {
    res.status(500).json({ error: err?.message || "Failed to probe capabilities" });
  }
});

app.get("/api/interfaces", (_req, res) => {
  res.json({ interfaces: getLocalInterfaces() });
});

app.get("/api/network-context", (req, res) => {
  const ifaces = getLocalInterfaces();
  const hasLanNic = ifaces.some(
    (i) => !i.internal && !i.address.startsWith("169.254.")
  );
  const forwarded = req.headers["x-forwarded-for"];
  const rawClientIp = Array.isArray(forwarded)
    ? forwarded[0]
    : typeof forwarded === "string"
    ? forwarded.split(",")[0].trim()
    : req.socket.remoteAddress || "";
  const clientPublicIp = rawClientIp.replace(/^::ffff:/, "");

  res.json({
    isCloudContainer: !hasLanNic,
    clientPublicIp: clientPublicIp && clientPublicIp !== "::1" && clientPublicIp !== "127.0.0.1" ? clientPublicIp : null,
    interfaces: ifaces,
  });
});

app.get("/api/agent/script.py", (_req, res) => {
  res.setHeader("Content-Disposition", "attachment; filename=netvolt_agent.py");
  res.setHeader("Content-Type", "text/x-python; charset=utf-8");
  res.send(PYTHON_LOCAL_AGENT_SCRIPT);
});

// Subnets CRUD
app.get("/api/subnets", (_req, res) => {
  res.json(store.subnets);
});

app.post("/api/subnets", (req, res) => {
  const { name, cidr, description } = req.body || {};
  if (!name || !cidr) {
    return res.status(400).json({ error: "Name and target CIDR/range are required" });
  }
  try {
    expandTarget(String(cidr));
  } catch (err: any) {
    return res.status(400).json({ error: err?.message || "Invalid CIDR or IP range" });
  }

  const newSubnet: Subnet = {
    id: `sub-${Date.now().toString(36)}`,
    name: String(name).trim(),
    cidr: String(cidr).trim(),
    description: description ? String(description).trim() : "",
    created_at: new Date().toISOString(),
  };
  store.subnets.push(newSubnet);
  store.save();
  res.status(201).json(newSubnet);
});

app.put("/api/subnets/:id", (req, res) => {
  const { id } = req.params;
  const { name, cidr, description } = req.body || {};
  const subnet = store.subnets.find((s) => s.id === id);
  if (!subnet) {
    return res.status(404).json({ error: "Subnet not found" });
  }
  if (cidr !== undefined) {
    try {
      expandTarget(String(cidr));
    } catch (err: any) {
      return res.status(400).json({ error: err?.message || "Invalid CIDR or IP range" });
    }
    subnet.cidr = String(cidr).trim();
  }
  if (name !== undefined) subnet.name = String(name).trim();
  if (description !== undefined) subnet.description = String(description).trim();
  store.save();
  res.json(subnet);
});

app.delete("/api/subnets/:id", (req, res) => {
  const { id } = req.params;
  const index = store.subnets.findIndex((s) => s.id === id);
  if (index === -1) {
    return res.status(404).json({ error: "Subnet not found" });
  }
  store.subnets.splice(index, 1);
  store.save();
  res.json({ success: true });
});

// Devices Inventory
app.get("/api/devices", (_req, res) => {
  res.json(Array.from(store.devices.values()));
});

app.get("/api/devices/:ip", (req, res) => {
  const device = store.devices.get(req.params.ip);
  if (!device) {
    return res.status(404).json({ error: "Device not found" });
  }
  res.json(device);
});

app.post("/api/devices/:ip/tags", (req, res) => {
  const device = store.devices.get(req.params.ip);
  if (!device) {
    return res.status(404).json({ error: "Device not found" });
  }
  const { tags, notes } = req.body || {};
  if (Array.isArray(tags)) {
    device.tags = tags.map((t) => String(t).trim()).filter(Boolean);
  }
  if (notes !== undefined) {
    device.notes = String(notes);
  }
  store.devices.set(device.ip, device);
  store.save();
  res.json(device);
});

app.delete("/api/devices/:ip", (req, res) => {
  if (!store.devices.has(req.params.ip)) {
    return res.status(404).json({ error: "Device not found" });
  }
  store.devices.delete(req.params.ip);
  store.save();
  res.json({ success: true });
});

app.delete("/api/devices", (_req, res) => {
  store.devices.clear();
  store.save();
  res.json({ success: true });
});

app.post("/api/devices/import", (req, res) => {
  const { devices: incoming, scan } = req.body || {};
  if (!Array.isArray(incoming)) {
    return res.status(400).json({ error: "Expected devices array" });
  }

  const imported: Device[] = [];
  for (const item of incoming) {
    if (!item || !item.ip) continue;
    const merged = mergeDeviceRecord(String(item.ip), {
      hostname: item.hostname ? String(item.hostname) : undefined,
      mac: item.mac ? String(item.mac) : undefined,
      vendor: item.vendor ? String(item.vendor) : undefined,
      latency_ms: typeof item.latency_ms === "number" ? item.latency_ms : undefined,
      open_ports: Array.isArray(item.open_ports) ? item.open_ports : [],
      snmp: item.snmp || undefined,
      sourceMethod: item.source ? String(item.source) : "local-agent",
    });
    imported.push(merged);
  }

  if (scan && scan.id) {
    const existingIdx = store.scans.findIndex((s) => s.id === scan.id);
    const normalizedScan: ScanTask = {
      id: String(scan.id),
      targets: Array.isArray(scan.targets) ? scan.targets : [],
      resolved_host_count: Number(scan.resolved_host_count || imported.length),
      methods: Array.isArray(scan.methods) ? scan.methods : ["icmp", "ports"],
      ports: String(scan.ports || ""),
      snmp_community: String(scan.snmp_community || "public"),
      status: scan.status || "completed",
      progress: Number(scan.progress ?? 100),
      stage: String(scan.stage || "Imported from Local Agent"),
      devices_found: imported.length,
      hosts_scanned: Number(scan.hosts_scanned || scan.resolved_host_count || imported.length),
      logs: Array.isArray(scan.logs) ? scan.logs : [],
      created_at: scan.created_at || new Date().toISOString(),
      completed_at: scan.completed_at || new Date().toISOString(),
    };
    if (existingIdx >= 0) {
      store.scans[existingIdx] = normalizedScan;
    } else {
      store.scans.unshift(normalizedScan);
    }
  }

  store.save();
  res.json({ importedCount: imported.length, devices: imported });
});

// Scans
app.get("/api/scans", (_req, res) => {
  res.json(store.scans);
});

app.get("/api/scan/:id", (req, res) => {
  const scan = store.scans.find((s) => s.id === req.params.id);
  if (!scan) {
    return res.status(404).json({ error: "Scan not found" });
  }
  res.json(scan);
});

app.post("/api/scan", async (req, res) => {
  const { targets, methods, ports, snmp_community } = req.body || {};
  if (!targets || !Array.isArray(targets) || targets.length === 0) {
    return res.status(400).json({ error: "At least one target IP, CIDR, or range is required" });
  }

  const allowedMethods: ScanMethod[] = ["icmp", "ports", "snmp", "scapy", "nmap"];
  const requestedMethods: ScanMethod[] = Array.isArray(methods)
    ? methods.filter((m: any): m is ScanMethod => allowedMethods.includes(m))
    : ["icmp", "ports"];

  if (requestedMethods.length === 0) {
    return res.status(400).json({ error: "Select at least one discovery method" });
  }

  try {
    const scan = await startRealScan({
      targets: targets.map((t: any) => String(t).trim()).filter(Boolean),
      methods: requestedMethods,
      ports: ports ? String(ports) : "22,80,443,161,3000,5432,8000,8080",
      snmp_community: snmp_community ? String(snmp_community) : "public",
    });
    res.status(202).json(scan);
  } catch (err: any) {
    res.status(400).json({ error: err?.message || "Failed to start scan" });
  }
});

app.post("/api/scan/:id/cancel", (req, res) => {
  const ok = cancelScan(req.params.id);
  if (!ok) {
    return res.status(404).json({ error: "Running scan not found" });
  }
  res.json({ success: true });
});

// Exports
app.get("/api/export/json", (_req, res) => {
  const deviceList = Array.from(store.devices.values());
  res.setHeader("Content-Disposition", "attachment; filename=netvolt-inventory.json");
  res.setHeader("Content-Type", "application/json");
  res.send(
    JSON.stringify(
      {
        exported_at: new Date().toISOString(),
        total: deviceList.length,
        devices: deviceList,
      },
      null,
      2
    )
  );
});

app.get("/api/export/csv", (_req, res) => {
  const deviceList = Array.from(store.devices.values());
  let csv = "IP,Hostname,MAC,Vendor,State,LatencyMs,OpenPorts,Source,LastSeen,Tags\n";
  for (const d of deviceList) {
    const portsStr = d.open_ports.map((p) => `${p.port}/${p.name}`).join(";");
    const tagsStr = (d.tags || []).join("|");
    csv += `"${d.ip}","${d.hostname}","${d.mac}","${d.vendor}","${d.state}","${d.latency_ms ?? ""}","${portsStr}","${d.source}","${d.last_seen}","${tagsStr}"\n`;
  }
  res.setHeader("Content-Disposition", "attachment; filename=netvolt-inventory.csv");
  res.setHeader("Content-Type", "text/csv");
  res.send(csv);
});

// AI Network Security Advisor (Gemini API)
app.post("/api/ai/analyze", async (_req, res) => {
  try {
    const deviceList = Array.from(store.devices.values());
    if (deviceList.length === 0) {
      return res.status(400).json({
        error: "No discovered devices in inventory yet. Run a network scan first.",
      });
    }
    if (!process.env.GEMINI_API_KEY) {
      return res.status(400).json({
        error: "GEMINI_API_KEY is not configured in environment secrets.",
      });
    }

    const prompt = `You are a Network Security Engineer reviewing real host discovery output from NetVOLT.
Analyze the following discovered device inventory and provide a concise, technical Markdown report covering:
1. Summary of discovered hosts, open ports, and exposed services.
2. Security observations (exposed unencrypted services, unnecessary ports, SNMP exposure, banner disclosures).
3. Recommended remediation and firewall/segmentation actions.

Discovered Devices:
${JSON.stringify(deviceList, null, 2)}`;

    const ai = getAiClient();
    const response = await ai.models.generateContent({
      model: "gemini-4-hydrogen",
      contents: prompt,
      config: {
        systemInstruction:
          "You are a senior network security engineer. Base your analysis strictly on the provided scanned device data. Be concise and technical.",
      },
    });

    res.json({ analysis: response.text || "No analysis generated." });
  } catch (error: any) {
    console.error("AI Analysis error:", error);
    res.status(500).json({
      error: error?.message || "Failed to generate AI network analysis.",
    });
  }
});

// Download complete standalone local project as a .zip bundle
app.get("/api/download-app", (_req, res) => {
  try {
    const root = process.cwd();
    const files: ZipInputFile[] = [];
    const rootFiles = [
      "package.json",
      "server.ts",
      "index.html",
      "tsconfig.json",
      "vite.config.ts",
      ".env.example",
      ".gitignore",
      "README.md",
      "metadata.json",
    ];

    for (const rel of rootFiles) {
      const full = path.join(root, rel);
      if (fs.existsSync(full)) {
        files.push({ name: `NetVOLT/${rel}`, data: fs.readFileSync(full) });
      }
    }

    const collectDir = (dirRel: string) => {
      const fullDir = path.join(root, dirRel);
      if (!fs.existsSync(fullDir)) return;
      for (const entry of fs.readdirSync(fullDir, { withFileTypes: true })) {
        const relPath = path.posix.join(dirRel.replace(/\\/g, "/"), entry.name);
        if (entry.isDirectory()) {
          collectDir(relPath);
        } else if (entry.isFile()) {
          files.push({
            name: `NetVOLT/${relPath}`,
            data: fs.readFileSync(path.join(root, relPath)),
          });
        }
      }
    };

    collectDir("src");
    collectDir("server");
    collectDir("shared");

    files.push({
      name: "NetVOLT/start-windows.bat",
      data: Buffer.from(
        "@echo off\r\necho Installing dependencies (first run only)...\r\nif not exist node_modules call npm install\r\necho Starting NetVOLT on http://localhost:3000 ...\r\ncall npm run dev\r\npause\r\n",
        "utf8"
      ),
    });

    files.push({
      name: "NetVOLT/start.sh",
      data: Buffer.from(
        "#!/usr/bin/env bash\nset -e\nif [ ! -d node_modules ]; then\n  npm install\nfi\necho \"Starting NetVOLT on http://localhost:3000 ...\"\nnpm run dev\n",
        "utf8"
      ),
    });

    const zipBuffer = buildZipArchive(files);
    res.setHeader("Content-Disposition", "attachment; filename=netvolt-local.zip");
    res.setHeader("Content-Type", "application/zip");
    res.setHeader("Content-Length", String(zipBuffer.length));
    res.send(zipBuffer);
  } catch (err: any) {
    res.status(500).json({ error: err?.message || "Failed to build local ZIP bundle" });
  }
});

async function startServer() {
  if (process.env.NODE_ENV !== "production") {
    const vite = await createViteServer({
      server: { middlewareMode: true, hmr: false },
      appType: "spa",
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), "dist");
    app.use(express.static(distDir));
    app.get("*", (_req, res) => {
      res.sendFile(path.join(distDir, "index.html"));
    });
  }

  const PORT = 3000;
  app.listen(PORT, "0.0.0.0", () => {
    console.log(`NetVOLT listening on http://0.0.0.0:${PORT}`);
  });
}

startServer();
