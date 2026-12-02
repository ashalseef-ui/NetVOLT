import React, { useEffect, useMemo, useRef, useState } from "react";
import {
  Network,
  Server,
  Play,
  Plus,
  Trash2,
  Download,
  Search,
  Square,
  Sliders,
  Layers,
  Clock,
  Sparkles,
  RefreshCw,
  X,
  AlertCircle,
  CheckCircle2,
  Terminal,
  Pencil,
  Laptop,
  Cloud,
  Upload,
  Copy,
  Check,
} from "lucide-react";
import { PYTHON_LOCAL_AGENT_SCRIPT } from "../shared/agentScript";

interface OpenPort {
  port: number;
  protocol: "tcp" | "udp";
  name: string;
  product?: string;
  banner?: string;
}

interface SnmpInfo {
  sysName?: string;
  sysDescr?: string;
  sysLocation?: string;
  sysUpTime?: string;
}

interface Device {
  ip: string;
  hostname: string;
  mac: string;
  vendor: string;
  state: "up" | "down";
  latency_ms?: number;
  open_ports: OpenPort[];
  snmp?: SnmpInfo;
  source: string;
  last_seen: string;
  tags: string[];
  notes: string;
}

interface Subnet {
  id: string;
  name: string;
  cidr: string;
  description: string;
  created_at: string;
}

type ScanMethod = "icmp" | "ports" | "snmp" | "scapy" | "nmap";

interface ScanLogEntry {
  timestamp: string;
  level: "info" | "warn" | "error";
  message: string;
}

interface ScanTask {
  id: string;
  targets: string[];
  resolved_host_count: number;
  methods: ScanMethod[];
  ports: string;
  snmp_community: string;
  status: "running" | "completed" | "failed" | "cancelled";
  progress: number;
  stage: string;
  devices_found: number;
  hosts_scanned: number;
  logs: ScanLogEntry[];
  created_at: string;
  completed_at?: string;
}

interface ScannerCapability {
  id: ScanMethod;
  name: string;
  available: boolean;
  requiresElevation?: boolean;
  details: string;
}

interface LocalInterfaceInfo {
  name: string;
  address: string;
  netmask: string;
  cidr: string | null;
  mac: string;
  internal: boolean;
}

interface NetworkContext {
  isCloudContainer: boolean;
  clientPublicIp: string | null;
  interfaces: LocalInterfaceInfo[];
}

interface LocalAgentHealth {
  status: string;
  local_ip: string;
  suggested_cidr: string;
  hostname: string;
  platform: string;
}

const LOCAL_AGENT_URL = "http://127.0.0.1:8765";

function isPrivateIpOrRangeInput(raw: string): boolean {
  const tokens = raw
    .split(/[\n,]+/)
    .map((s) => s.trim())
    .filter(Boolean);
  return tokens.some((t) => {
    const ipPart = t.split("/")[0].split("-")[0].trim();
    const parts = ipPart.split(".").map(Number);
    if (parts.length !== 4 || parts.some((n) => Number.isNaN(n))) return false;
    const [a, b] = parts;
    return (
      a === 10 ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168)
    );
  });
}

export default function App() {
  const [activeTab, setActiveTab] = useState<"inventory" | "subnets" | "scans" | "ai">("inventory");
  const [devices, setDevices] = useState<Device[]>([]);
  const [subnets, setSubnets] = useState<Subnet[]>([]);
  const [scans, setScans] = useState<ScanTask[]>([]);
  const [capabilities, setCapabilities] = useState<ScannerCapability[]>([]);
  const [netContext, setNetContext] = useState<NetworkContext | null>(null);
  const [isLoading, setIsLoading] = useState(true);

  // Scanner Mode: cloud server vs local loopback agent
  const [scanMode, setScanMode] = useState<"cloud" | "agent">("cloud");
  const [agentHealth, setAgentHealth] = useState<LocalAgentHealth | null>(null);
  const [activeAgentScan, setActiveAgentScan] = useState<(ScanTask & { devices?: Device[] }) | null>(
    null
  );
  const importedAgentScanIds = useRef<Set<string>>(new Set());
  const fileImportRef = useRef<HTMLInputElement | null>(null);
  const [agentCopied, setAgentCopied] = useState(false);

  const downloadAgentScript = () => {
    const blob = new Blob([PYTHON_LOCAL_AGENT_SCRIPT], {
      type: "text/x-python;charset=utf-8",
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "netvolt_agent.py";
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  };

  const copyAgentScript = async () => {
    try {
      await navigator.clipboard.writeText(PYTHON_LOCAL_AGENT_SCRIPT);
      setAgentCopied(true);
      setTimeout(() => setAgentCopied(false), 2000);
    } catch {
      downloadAgentScript();
    }
  };

  const downloadCsv = () => {
    let csv = "IP,Hostname,MAC,Vendor,State,LatencyMs,OpenPorts,Source,LastSeen,Tags\n";
    for (const d of devices) {
      const portsStr = d.open_ports.map((p) => `${p.port}/${p.name}`).join(";");
      const tagsStr = (d.tags || []).join("|");
      csv += `"${d.ip}","${d.hostname}","${d.mac}","${d.vendor}","${d.state}","${d.latency_ms ?? ""}","${portsStr}","${d.source}","${d.last_seen}","${tagsStr}"\n`;
    }
    const blob = new Blob([csv], { type: "text/csv;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "netvolt-inventory.csv";
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  };

  const [isDownloadingApp, setIsDownloadingApp] = useState(false);

  const downloadAppZip = async () => {
    setIsDownloadingApp(true);
    setScanError(null);
    try {
      const res = await fetch("/api/download-app");
      if (!res.ok) {
        setScanError("Failed to generate local app ZIP.");
        return;
      }
      const contentType = res.headers.get("content-type") || "";
      if (!contentType.includes("zip") && !contentType.includes("octet-stream")) {
        setScanError("Unexpected response while downloading ZIP.");
        return;
      }
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = "netvolt-local.zip";
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
    } catch {
      setScanError("Network error while downloading local app ZIP.");
    } finally {
      setIsDownloadingApp(false);
    }
  };

  // Scan form state
  const [targetsInput, setTargetsInput] = useState("");
  const [selectedMethods, setSelectedMethods] = useState<ScanMethod[]>(["icmp", "ports", "snmp"]);
  const [portsInput, setPortsInput] = useState("22,80,443,161,3000,3306,5432,6379,8000,8080");
  const [snmpCommunity, setSnmpCommunity] = useState("public");
  const [scanError, setScanError] = useState<string | null>(null);
  const [importStatus, setImportStatus] = useState<string | null>(null);
  const [isStartingScan, setIsStartingScan] = useState(false);

  // Subnet modal state
  const [isSubnetModalOpen, setIsSubnetModalOpen] = useState(false);
  const [editingSubnetId, setEditingSubnetId] = useState<string | null>(null);
  const [subnetName, setSubnetName] = useState("");
  const [subnetCidr, setSubnetCidr] = useState("");
  const [subnetDesc, setSubnetDesc] = useState("");
  const [subnetError, setSubnetError] = useState<string | null>(null);
  const [confirmDeleteSubnetId, setConfirmDeleteSubnetId] = useState<string | null>(null);

  // Device detail modal state
  const [selectedDevice, setSelectedDevice] = useState<Device | null>(null);
  const [deviceNotes, setDeviceNotes] = useState("");
  const [deviceTags, setDeviceTags] = useState("");
  const [deviceSaveMessage, setDeviceSaveMessage] = useState<string | null>(null);

  // Inventory controls
  const [searchQuery, setSearchQuery] = useState("");
  const [filterSource, setFilterSource] = useState("all");
  const [confirmClearInventory, setConfirmClearInventory] = useState(false);

  // Scan history log expansion
  const [expandedScanId, setExpandedScanId] = useState<string | null>(null);

  // AI Analysis state
  const [aiAnalysis, setAiAnalysis] = useState<string | null>(null);
  const [aiError, setAiError] = useState<string | null>(null);
  const [isAiLoading, setIsAiLoading] = useState(false);

  const runningCloudScan = useMemo(
    () => scans.find((s) => s.status === "running") || null,
    [scans]
  );

  const runningScan = activeAgentScan?.status === "running" ? activeAgentScan : runningCloudScan;

  const showCloudLanWarning = useMemo(() => {
    return (
      scanMode === "cloud" &&
      Boolean(netContext?.isCloudContainer) &&
      isPrivateIpOrRangeInput(targetsInput)
    );
  }, [scanMode, netContext, targetsInput]);

  const fetchAll = async () => {
    try {
      const [devRes, subRes, scanRes] = await Promise.all([
        fetch("/api/devices"),
        fetch("/api/subnets"),
        fetch("/api/scans"),
      ]);
      if (devRes.ok) setDevices(await devRes.json());
      if (subRes.ok) setSubnets(await subRes.json());
      if (scanRes.ok) setScans(await scanRes.json());
    } catch (err) {
      console.error("Failed to fetch NetVOLT state:", err);
    } finally {
      setIsLoading(false);
    }
  };

  const fetchEnvironment = async () => {
    try {
      const [capRes, ctxRes] = await Promise.all([
        fetch("/api/capabilities"),
        fetch("/api/network-context"),
      ]);
      if (capRes.ok) {
        const data = await capRes.json();
        setCapabilities(data.capabilities || []);
      }
      if (ctxRes.ok) {
        const data: NetworkContext = await ctxRes.json();
        setNetContext(data);
        if (!data.isCloudContainer) {
          setScanMode("cloud");
        }
      }
    } catch (err) {
      console.error("Failed to inspect environment:", err);
    }
  };

  const checkLocalAgent = async () => {
    try {
      const controller = new AbortController();
      const t = setTimeout(() => controller.abort(), 900);
      const res = await fetch(`${LOCAL_AGENT_URL}/health`, {
        signal: controller.signal,
      });
      clearTimeout(t);
      if (res.ok) {
        const data: LocalAgentHealth = await res.json();
        setAgentHealth(data);
        return true;
      }
    } catch {
      // Agent not running locally
    }
    setAgentHealth(null);
    return false;
  };

  useEffect(() => {
    fetchAll();
    fetchEnvironment();
    checkLocalAgent();
  }, []);

  // Poll cloud scans when idle or running
  useEffect(() => {
    const intervalMs = runningCloudScan ? 1000 : 4000;
    const timer = setInterval(fetchAll, intervalMs);
    return () => clearInterval(timer);
  }, [runningCloudScan]);

  // Poll local agent health periodically when in agent mode or cloud container
  useEffect(() => {
    const timer = setInterval(() => {
      checkLocalAgent();
    }, 5000);
    return () => clearInterval(timer);
  }, []);

  // Poll active local agent scan and import results on completion
  useEffect(() => {
    if (!activeAgentScan || activeAgentScan.status !== "running") return;

    const timer = setInterval(async () => {
      try {
        const res = await fetch(`${LOCAL_AGENT_URL}/scan/${activeAgentScan.id}`);
        if (!res.ok) return;
        const data: ScanTask & { devices?: Device[] } = await res.json();
        setActiveAgentScan(data);

        if (
          data.status === "completed" &&
          !importedAgentScanIds.current.has(data.id)
        ) {
          importedAgentScanIds.current.add(data.id);
          await fetch("/api/devices/import", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              devices: data.devices || [],
              scan: data,
            }),
          });
          await fetchAll();
        }
      } catch (err) {
        console.error("Failed polling local agent scan:", err);
      }
    }, 800);

    return () => clearInterval(timer);
  }, [activeAgentScan]);

  const startScan = async (e: React.FormEvent) => {
    e.preventDefault();
    setScanError(null);
    setImportStatus(null);

    const targets = targetsInput
      .split(/[\n,]+/)
      .map((t) => t.trim())
      .filter(Boolean);

    if (targets.length === 0) {
      setScanError("Enter at least one IP, CIDR subnet, IP range, or hostname.");
      return;
    }
    if (selectedMethods.length === 0) {
      setScanError("Select at least one discovery method.");
      return;
    }

    setIsStartingScan(true);
    try {
      if (scanMode === "agent") {
        if (!agentHealth) {
          setScanError(
            "Local Agent is not running on 127.0.0.1:8765. Download and start netvolt_agent.py on your machine first."
          );
          return;
        }
        const res = await fetch(`${LOCAL_AGENT_URL}/scan`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            targets,
            methods: selectedMethods,
            ports: portsInput,
            snmp_community: snmpCommunity,
          }),
        });
        const data = await res.json();
        if (!res.ok) {
          setScanError(data.error || "Local agent failed to start scan.");
        } else {
          setActiveAgentScan(data);
        }
        return;
      }

      const res = await fetch("/api/scan", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          targets,
          methods: selectedMethods,
          ports: portsInput,
          snmp_community: snmpCommunity,
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        setScanError(data.error || "Failed to start scan.");
      } else {
        await fetchAll();
        setExpandedScanId(data.id);
      }
    } catch {
      setScanError(
        scanMode === "agent"
          ? "Cannot reach Local Agent at http://127.0.0.1:8765."
          : "Network error communicating with scanner backend."
      );
    } finally {
      setIsStartingScan(false);
    }
  };

  const handleCancelScan = async (scanId: string) => {
    try {
      if (activeAgentScan?.id === scanId) {
        await fetch(`${LOCAL_AGENT_URL}/scan/${scanId}/cancel`, { method: "POST" });
        setActiveAgentScan((prev) => (prev ? { ...prev, status: "cancelled" } : null));
      } else {
        await fetch(`/api/scan/${scanId}/cancel`, { method: "POST" });
        await fetchAll();
      }
    } catch (err) {
      console.error("Failed to cancel scan:", err);
    }
  };

  const handleJsonImport = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setImportStatus(null);
    setScanError(null);
    try {
      const text = await file.text();
      const parsed = JSON.parse(text);
      const list = Array.isArray(parsed) ? parsed : parsed.devices;
      if (!Array.isArray(list)) {
        setScanError("Invalid JSON file: expected an array of devices or { devices: [...] }.");
        return;
      }
      const res = await fetch("/api/devices/import", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ devices: list }),
      });
      const data = await res.json();
      if (!res.ok) {
        setScanError(data.error || "Import failed.");
      } else {
        setImportStatus(`Imported ${data.importedCount} device(s) from ${file.name}.`);
        await fetchAll();
      }
    } catch {
      setScanError("Failed to parse JSON scan file.");
    } finally {
      e.target.value = "";
    }
  };

  const openAddSubnet = () => {
    setEditingSubnetId(null);
    setSubnetName("");
    setSubnetCidr("");
    setSubnetDesc("");
    setSubnetError(null);
    setIsSubnetModalOpen(true);
  };

  const openEditSubnet = (sub: Subnet) => {
    setEditingSubnetId(sub.id);
    setSubnetName(sub.name);
    setSubnetCidr(sub.cidr);
    setSubnetDesc(sub.description);
    setSubnetError(null);
    setIsSubnetModalOpen(true);
  };

  const handleSaveSubnet = async (e: React.FormEvent) => {
    e.preventDefault();
    setSubnetError(null);
    const url = editingSubnetId ? `/api/subnets/${editingSubnetId}` : "/api/subnets";
    const method = editingSubnetId ? "PUT" : "POST";

    try {
      const res = await fetch(url, {
        method,
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          name: subnetName,
          cidr: subnetCidr,
          description: subnetDesc,
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        setSubnetError(data.error || "Failed to save subnet.");
        return;
      }
      setIsSubnetModalOpen(false);
      await fetchAll();
    } catch {
      setSubnetError("Network error while saving subnet.");
    }
  };

  const handleDeleteSubnet = async (id: string) => {
    try {
      await fetch(`/api/subnets/${id}`, { method: "DELETE" });
      setConfirmDeleteSubnetId(null);
      await fetchAll();
    } catch (err) {
      console.error("Failed to delete subnet:", err);
    }
  };

  const handleClearInventory = async () => {
    try {
      await fetch("/api/devices", { method: "DELETE" });
      setConfirmClearInventory(false);
      setSelectedDevice(null);
      await fetchAll();
    } catch (err) {
      console.error("Failed to clear inventory:", err);
    }
  };

  const handleDeleteDevice = async (ip: string) => {
    try {
      await fetch(`/api/devices/${encodeURIComponent(ip)}`, { method: "DELETE" });
      if (selectedDevice?.ip === ip) setSelectedDevice(null);
      await fetchAll();
    } catch (err) {
      console.error("Failed to remove device:", err);
    }
  };

  const saveDeviceMetadata = async () => {
    if (!selectedDevice) return;
    setDeviceSaveMessage(null);
    const tagArray = deviceTags
      .split(",")
      .map((t) => t.trim())
      .filter(Boolean);
    try {
      const res = await fetch(`/api/devices/${encodeURIComponent(selectedDevice.ip)}/tags`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ tags: tagArray, notes: deviceNotes }),
      });
      if (res.ok) {
        const updated = await res.json();
        setSelectedDevice(updated);
        setDeviceSaveMessage("Saved");
        await fetchAll();
      }
    } catch (err) {
      console.error("Failed to save device metadata:", err);
    }
  };

  const runAiAnalysis = async () => {
    setIsAiLoading(true);
    setAiAnalysis(null);
    setAiError(null);
    try {
      const res = await fetch("/api/ai/analyze", { method: "POST" });
      const data = await res.json();
      if (!res.ok) {
        setAiError(data.error || "Failed to generate AI analysis.");
      } else {
        setAiAnalysis(data.analysis);
      }
    } catch {
      setAiError("Error communicating with AI endpoint.");
    } finally {
      setIsAiLoading(false);
    }
  };

  const filteredDevices = useMemo(() => {
    const q = searchQuery.toLowerCase();
    return devices.filter((d) => {
      const matchesSearch =
        !q ||
        d.ip.toLowerCase().includes(q) ||
        d.hostname.toLowerCase().includes(q) ||
        d.mac.toLowerCase().includes(q) ||
        d.vendor.toLowerCase().includes(q) ||
        d.open_ports.some(
          (p) =>
            String(p.port).includes(q) ||
            p.name.toLowerCase().includes(q) ||
            (p.product && p.product.toLowerCase().includes(q))
        );
      const matchesSource = filterSource === "all" || d.source.includes(filterSource);
      return matchesSearch && matchesSource;
    });
  }, [devices, searchQuery, filterSource]);

  const capabilityMap = useMemo(() => {
    const map = new Map<ScanMethod, ScannerCapability>();
    for (const c of capabilities) map.set(c.id, c);
    return map;
  }, [capabilities]);

  const latestCompletedZeroScan = useMemo(() => {
    if (scans.length === 0) return null;
    const latest = scans[0];
    if (latest.status === "completed" && latest.devices_found === 0) return latest;
    return null;
  }, [scans]);

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 flex flex-col">
      {/* Top Header: 3-zone contract */}
      <header className="border-b border-slate-800 bg-slate-900/90 backdrop-blur sticky top-0 z-30 px-6 py-3 flex items-center justify-between gap-8">
        <div className="flex items-center gap-2.5 shrink-0">
          <Network className="w-5 h-5 text-cyan-400" />
          <span className="text-base font-bold tracking-tight text-white whitespace-nowrap">
            NetVOLT
          </span>
        </div>

        <nav className="flex items-center gap-6 text-sm font-medium overflow-x-auto">
          {[
            { id: "inventory", label: `Inventory (${devices.length})` },
            { id: "subnets", label: `Subnets (${subnets.length})` },
            { id: "scans", label: `Scan History (${scans.length})` },
            { id: "ai", label: "Security Advisor" },
          ].map((tab) => {
            const isActive = activeTab === tab.id;
            return (
              <button
                key={tab.id}
                onClick={() => setActiveTab(tab.id as any)}
                className={`py-1 whitespace-nowrap shrink-0 border-b-2 transition-colors cursor-pointer ${
                  isActive
                    ? "text-cyan-400 border-cyan-400"
                    : "text-slate-400 border-transparent hover:text-slate-100"
                }`}
              >
                {tab.label}
              </button>
            );
          })}
        </nav>

        <div className="flex items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={downloadAppZip}
            disabled={isDownloadingApp}
            className="flex items-center gap-1.5 px-3.5 py-1.5 bg-cyan-600 hover:bg-cyan-500 text-white text-xs font-medium rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer disabled:opacity-50"
          >
            <Download className="w-3.5 h-3.5" />
            <span>{isDownloadingApp ? "Preparing ZIP..." : "Download Local App"}</span>
          </button>
        </div>
      </header>

      {/* Running Scan Banner */}
      {runningScan && (
        <div className="bg-slate-900 border-b border-cyan-500/40 px-6 py-3 flex flex-col md:flex-row items-start md:items-center justify-between gap-4">
          <div className="flex items-center gap-3 min-w-0">
            <RefreshCw className="w-4 h-4 text-cyan-400 animate-spin shrink-0" />
            <div className="min-w-0">
              <div className="flex items-center gap-2 text-xs font-semibold text-white">
                <span className="font-mono">{runningScan.progress}%</span>
                <span aria-hidden="true">·</span>
                <span className="truncate font-mono text-cyan-300">
                  {runningScan.targets.join(", ")}
                </span>
              </div>
              <p className="text-xs text-slate-400 truncate">{runningScan.stage}</p>
            </div>
          </div>
          <div className="flex items-center gap-3 w-full md:w-auto shrink-0">
            <div className="flex-1 md:w-56 bg-slate-800 rounded-full h-2 overflow-hidden">
              <div
                className="bg-cyan-500 h-full transition-all duration-300"
                style={{ width: `${runningScan.progress}%` }}
              />
            </div>
            <button
              onClick={() => handleCancelScan(runningScan.id)}
              className="flex items-center gap-1 px-2.5 py-1 bg-red-950/60 hover:bg-red-900/80 text-red-300 border border-red-800/60 rounded-lg text-xs font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Square className="w-3 h-3 fill-current" />
              <span>Stop</span>
            </button>
          </div>
        </div>
      )}

      {/* Main Workspace */}
      <div className="flex-1 flex flex-col lg:flex-row">
        {/* Left Sidebar */}
        <aside className="w-full lg:w-88 border-b lg:border-b-0 lg:border-r border-slate-800 bg-slate-900/30 p-5 flex flex-col gap-5 shrink-0">
          {/* Scanner Source Selector (Cloud Server vs Local LAN Agent) */}
          <section className="flex flex-col gap-2.5">
            <div className="flex items-center justify-between">
              <span className="text-xs font-semibold text-slate-300">Scanner Execution Host</span>
              <button
                type="button"
                onClick={() => checkLocalAgent()}
                className="text-[11px] text-cyan-400 hover:text-cyan-300 cursor-pointer"
              >
                Refresh Agent
              </button>
            </div>

            <div className="grid grid-cols-2 gap-1.5 p-1 bg-slate-950 border border-slate-800 rounded-lg">
              <button
                type="button"
                onClick={() => setScanMode("agent")}
                className={`flex items-center justify-center gap-1.5 py-1.5 px-2 rounded-md text-xs font-medium transition-colors cursor-pointer ${
                  scanMode === "agent"
                    ? "bg-cyan-600 text-white"
                    : "text-slate-400 hover:text-slate-200"
                }`}
              >
                <Laptop className="w-3.5 h-3.5" />
                <span>Local LAN Agent</span>
              </button>
              <button
                type="button"
                onClick={() => setScanMode("cloud")}
                className={`flex items-center justify-center gap-1.5 py-1.5 px-2 rounded-md text-xs font-medium transition-colors cursor-pointer ${
                  scanMode === "cloud"
                    ? "bg-cyan-600 text-white"
                    : "text-slate-400 hover:text-slate-200"
                }`}
              >
                <Cloud className="w-3.5 h-3.5" />
                <span>Server Host</span>
              </button>
            </div>

            {scanMode === "agent" ? (
              agentHealth ? (
                <div className="p-3 rounded-lg bg-emerald-950/30 border border-emerald-800/50 text-xs flex flex-col gap-1.5">
                  <div className="flex items-center justify-between text-emerald-300 font-medium">
                    <span>Connected: {agentHealth.hostname}</span>
                    <span className="font-mono text-[11px]">{agentHealth.platform}</span>
                  </div>
                  <div className="text-[11px] text-slate-300 font-mono">
                    Local IP: {agentHealth.local_ip} · LAN: {agentHealth.suggested_cidr}
                  </div>
                  <div className="flex gap-1.5 mt-1">
                    <button
                      type="button"
                      onClick={() => setTargetsInput(agentHealth.suggested_cidr)}
                      className="px-2 py-1 bg-emerald-900/60 hover:bg-emerald-800/70 text-emerald-200 rounded text-[11px] font-mono cursor-pointer"
                    >
                      Scan {agentHealth.suggested_cidr}
                    </button>
                    <button
                      type="button"
                      onClick={() => setTargetsInput(agentHealth.local_ip)}
                      className="px-2 py-1 bg-slate-900 hover:bg-slate-800 text-slate-300 rounded text-[11px] font-mono border border-slate-700 cursor-pointer"
                    >
                      Scan {agentHealth.local_ip}
                    </button>
                  </div>
                </div>
              ) : (
                <div className="p-3 rounded-lg bg-slate-900 border border-slate-800 text-xs flex flex-col gap-2">
                  <p className="text-slate-300 leading-relaxed">
                    To scan private LAN networks (like{" "}
                    <span className="font-mono text-cyan-300">10.10.102.0/24</span>) from a cloud
                    browser session, run the zero-dependency Python agent on your machine:
                  </p>
                  <code className="block bg-slate-950 border border-slate-800 rounded p-2 text-[11px] font-mono text-cyan-300 select-all">
                    python3 netvolt_agent.py
                  </code>
                  <div className="flex flex-wrap items-center gap-1.5">
                    <button
                      type="button"
                      onClick={downloadAgentScript}
                      className="flex-1 flex items-center justify-center gap-1.5 py-1.5 px-2.5 bg-cyan-600 hover:bg-cyan-500 text-white rounded-md text-xs font-medium transition-colors cursor-pointer whitespace-nowrap"
                    >
                      <Download className="w-3.5 h-3.5" />
                      <span>Download .py</span>
                    </button>
                    <button
                      type="button"
                      onClick={copyAgentScript}
                      className="flex items-center justify-center gap-1.5 py-1.5 px-2.5 bg-slate-800 hover:bg-slate-700 text-slate-200 rounded-md text-xs font-medium border border-slate-700 transition-colors cursor-pointer whitespace-nowrap"
                    >
                      {agentCopied ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                      <span>{agentCopied ? "Copied" : "Copy"}</span>
                    </button>
                    <button
                      type="button"
                      onClick={() => fileImportRef.current?.click()}
                      className="flex items-center justify-center gap-1.5 py-1.5 px-2.5 bg-slate-800 hover:bg-slate-700 text-slate-200 rounded-md text-xs font-medium border border-slate-700 transition-colors cursor-pointer whitespace-nowrap"
                    >
                      <Upload className="w-3.5 h-3.5" />
                      <span>Import JSON</span>
                    </button>
                  </div>
                    <input
                      ref={fileImportRef}
                      type="file"
                      accept=".json,application/json"
                      onChange={handleJsonImport}
                      className="hidden"
                    />
                </div>
              )
            ) : (
              netContext?.isCloudContainer && (
                <div className="p-2.5 rounded-lg bg-slate-900/90 border border-slate-800 text-[11px] text-slate-400 leading-relaxed">
                  Server Host runs inside an isolated cloud container. It can probe public IPs,
                  hostnames, or loopback{" "}
                  <span className="font-mono text-slate-300">127.0.0.1</span>—switch to{" "}
                  <button
                    type="button"
                    onClick={() => setScanMode("agent")}
                    className="text-cyan-400 underline cursor-pointer"
                  >
                    Local LAN Agent
                  </button>{" "}
                  to scan your local Wi-Fi/LAN.
                </div>
              )
            )}
          </section>

          <hr className="border-slate-800" />

          {/* Scan Form */}
          <section className="flex flex-col gap-3.5">
            <div className="flex items-center gap-2">
              <Sliders className="w-4 h-4 text-cyan-400" />
              <h2 className="text-sm font-semibold text-white">Scan Configuration</h2>
            </div>

            <form onSubmit={startScan} className="flex flex-col gap-3.5">
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">
                  Targets (IP, CIDR, Range, or Hostname)
                </label>
                <textarea
                  rows={2}
                  value={targetsInput}
                  onChange={(e) => setTargetsInput(e.target.value)}
                  placeholder={
                    scanMode === "agent"
                      ? "10.10.102.0/24\n192.168.1.1-192.168.1.50"
                      : "1.1.1.1\n127.0.0.1"
                  }
                  className="w-full bg-slate-950 border border-slate-800 rounded-lg p-2.5 text-xs text-slate-100 font-mono focus:outline-none focus:border-cyan-500 resize-y"
                />

                {scanMode === "cloud" && (
                  <div className="mt-2 flex flex-wrap gap-1.5">
                    {!netContext?.isCloudContainer &&
                      netContext?.interfaces
                        .filter((i) => !i.internal && i.cidr)
                        .map((iface) => (
                          <button
                            key={`${iface.name}-${iface.address}`}
                            type="button"
                            onClick={() => setTargetsInput(iface.cidr!)}
                            className="px-2 py-1 text-[11px] font-mono bg-emerald-950/50 hover:bg-emerald-900/60 text-emerald-300 border border-emerald-800/60 rounded transition-colors cursor-pointer"
                          >
                            {iface.name}: {iface.cidr}
                          </button>
                        ))}
                    {netContext?.clientPublicIp && (
                      <button
                        type="button"
                        onClick={() => setTargetsInput(netContext.clientPublicIp!)}
                        className="px-2 py-1 text-[11px] font-mono bg-slate-900 hover:bg-slate-800 text-cyan-300 border border-slate-800 rounded transition-colors cursor-pointer"
                      >
                        Your Public IP: {netContext.clientPublicIp}
                      </button>
                    )}
                    <button
                      type="button"
                      onClick={() => setTargetsInput("127.0.0.1")}
                      className="px-2 py-1 text-[11px] font-mono bg-slate-900 hover:bg-slate-800 text-slate-300 border border-slate-800 rounded transition-colors cursor-pointer"
                    >
                      Loopback: 127.0.0.1
                    </button>
                  </div>
                )}
              </div>

              {showCloudLanWarning && (
                <div className="flex items-start gap-2 p-2.5 rounded-lg bg-amber-950/50 border border-amber-700/60 text-xs text-amber-200 leading-relaxed">
                  <AlertCircle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
                  <div>
                    Private RFC1918 targets cannot be reached from the cloud server. Switch to{" "}
                    <button
                      type="button"
                      onClick={() => setScanMode("agent")}
                      className="underline font-semibold text-amber-100 cursor-pointer"
                    >
                      Local LAN Agent
                    </button>{" "}
                    to scan your local network.
                  </div>
                </div>
              )}

              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">
                  Discovery Methods
                </label>
                <div className="flex flex-col gap-1.5">
                  {(
                    [
                      { id: "icmp", label: "ICMP Ping + Reverse DNS" },
                      { id: "ports", label: "TCP Connect + Banner Scan" },
                      { id: "snmp", label: "SNMP v1/v2c MIB-II Query" },
                      { id: "scapy", label: "ARP Neighbor / L2 Discovery" },
                      { id: "nmap", label: "Nmap Binary Engine" },
                    ] as { id: ScanMethod; label: string }[]
                  ).map((m) => {
                    const cap = scanMode === "cloud" ? capabilityMap.get(m.id) : undefined;
                    const isChecked = selectedMethods.includes(m.id);
                    const isUnavailable = Boolean(cap && !cap.available);
                    return (
                      <label
                        key={m.id}
                        title={cap?.details || ""}
                        className={`flex items-start gap-2.5 p-2 rounded-lg border text-xs transition-colors ${
                          isUnavailable
                            ? "bg-slate-950/40 border-slate-800/60 text-slate-500 cursor-not-allowed"
                            : isChecked
                            ? "bg-cyan-500/10 border-cyan-500/40 text-slate-100 cursor-pointer"
                            : "bg-slate-950/60 border-slate-800 text-slate-300 hover:border-slate-700 cursor-pointer"
                        }`}
                      >
                        <input
                          type="checkbox"
                          disabled={isUnavailable}
                          checked={isChecked && !isUnavailable}
                          onChange={(e) => {
                            if (e.target.checked) {
                              setSelectedMethods([...selectedMethods, m.id]);
                            } else {
                              setSelectedMethods(selectedMethods.filter((x) => x !== m.id));
                            }
                          }}
                          className="mt-0.5 rounded border-slate-700 text-cyan-500 bg-slate-900 focus:ring-0"
                        />
                        <div className="min-w-0 flex-1">
                          <div className="flex items-center justify-between gap-2">
                            <span className="font-medium truncate">{m.label}</span>
                            {cap && !cap.available && (
                              <span className="text-[10px] text-amber-400 shrink-0">
                                Not installed
                              </span>
                            )}
                          </div>
                          {cap && (
                            <p className="text-[11px] text-slate-500 mt-0.5 leading-snug">
                              {cap.details}
                            </p>
                          )}
                        </div>
                      </label>
                    );
                  })}
                </div>
              </div>

              {(selectedMethods.includes("ports") || selectedMethods.includes("nmap")) && (
                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1">
                    TCP Ports
                  </label>
                  <input
                    type="text"
                    value={portsInput}
                    onChange={(e) => setPortsInput(e.target.value)}
                    placeholder="22,80,443,3000,8080"
                    className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs text-slate-100 font-mono focus:outline-none focus:border-cyan-500"
                  />
                </div>
              )}

              {selectedMethods.includes("snmp") && (
                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1">
                    SNMP Community
                  </label>
                  <input
                    type="text"
                    value={snmpCommunity}
                    onChange={(e) => setSnmpCommunity(e.target.value)}
                    placeholder="public"
                    className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs text-slate-100 font-mono focus:outline-none focus:border-cyan-500"
                  />
                </div>
              )}

              {scanError && (
                <div className="flex items-start gap-2 p-2.5 rounded-lg bg-red-950/60 border border-red-800/60 text-xs text-red-200">
                  <AlertCircle className="w-4 h-4 text-red-400 shrink-0 mt-0.5" />
                  <span>{scanError}</span>
                </div>
              )}

              {importStatus && (
                <div className="flex items-start gap-2 p-2.5 rounded-lg bg-emerald-950/60 border border-emerald-800/60 text-xs text-emerald-200">
                  <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
                  <span>{importStatus}</span>
                </div>
              )}

              <button
                type="submit"
                disabled={Boolean(runningScan) || isStartingScan}
                className="w-full flex items-center justify-center gap-2 bg-cyan-600 hover:bg-cyan-500 text-white font-medium py-2.5 px-4 rounded-lg text-xs transition-colors disabled:opacity-50 disabled:cursor-not-allowed cursor-pointer"
              >
                <Play className="w-3.5 h-3.5 fill-current" />
                <span>
                  {runningScan
                    ? "Scan in Progress"
                    : scanMode === "agent"
                    ? "Start Local LAN Scan"
                    : "Start Server Scan"}
                </span>
              </button>
            </form>
          </section>

          <hr className="border-slate-800" />

          {/* Saved Subnets Quick List */}
          <section className="flex flex-col gap-3">
            <div className="flex items-center justify-between">
              <h3 className="text-xs font-semibold text-slate-300">Saved Subnets</h3>
              <button
                onClick={openAddSubnet}
                className="flex items-center gap-1 text-xs text-cyan-400 hover:text-cyan-300 transition-colors cursor-pointer"
              >
                <Plus className="w-3.5 h-3.5" />
                <span>Add</span>
              </button>
            </div>

            {subnets.length === 0 ? (
              <p className="text-xs text-slate-500 py-1">
                No saved subnets yet. Add a CIDR or IP range for one-click scanning.
              </p>
            ) : (
              <div className="flex flex-col gap-2 max-h-56 overflow-y-auto">
                {subnets.map((sub) => (
                  <div
                    key={sub.id}
                    className="bg-slate-900 border border-slate-800 rounded-lg p-2.5 flex items-center justify-between gap-2"
                  >
                    <div className="min-w-0">
                      <div className="text-xs font-medium text-white truncate">{sub.name}</div>
                      <div className="text-[11px] font-mono text-cyan-400 truncate">{sub.cidr}</div>
                    </div>
                    <div className="flex items-center gap-1 shrink-0">
                      <button
                        onClick={() => setTargetsInput(sub.cidr)}
                        title="Load target into scan form"
                        className="p-1.5 bg-slate-800 hover:bg-cyan-600 text-slate-300 hover:text-white rounded transition-colors cursor-pointer"
                      >
                        <Play className="w-3 h-3" />
                      </button>
                      <button
                        onClick={() => openEditSubnet(sub)}
                        title="Edit subnet"
                        className="p-1.5 bg-slate-800 hover:bg-slate-700 text-slate-300 hover:text-white rounded transition-colors cursor-pointer"
                      >
                        <Pencil className="w-3 h-3" />
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </section>
        </aside>

        {/* Main Workspace */}
        <main className="flex-1 flex flex-col p-6 overflow-hidden">
          {activeTab === "inventory" && (
            <div className="flex-1 flex flex-col gap-4 overflow-hidden">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div>
                  <h1 className="text-lg font-semibold text-white">Discovered Devices</h1>
                  <p className="text-xs text-slate-400">
                    {devices.length} active host(s) discovered from real network probes
                  </p>
                </div>

                <div className="flex items-center gap-2.5 flex-wrap">
                  <div className="relative">
                    <Search className="w-3.5 h-3.5 text-slate-500 absolute left-3 top-2.5" />
                    <input
                      type="text"
                      placeholder="Filter IP, hostname, port, MAC..."
                      value={searchQuery}
                      onChange={(e) => setSearchQuery(e.target.value)}
                      className="bg-slate-900 border border-slate-800 rounded-lg pl-8 pr-3 py-1.5 text-xs text-slate-100 placeholder-slate-500 focus:outline-none focus:border-cyan-500 w-60"
                    />
                  </div>

                  <select
                    value={filterSource}
                    onChange={(e) => setFilterSource(e.target.value)}
                    className="bg-slate-900 border border-slate-800 rounded-lg px-3 py-1.5 text-xs text-slate-300 focus:outline-none focus:border-cyan-500"
                  >
                    <option value="all">All Sources</option>
                    <option value="icmp">ICMP</option>
                    <option value="tcp">TCP Ports</option>
                    <option value="snmp">SNMP</option>
                    <option value="arp">ARP</option>
                    <option value="nmap">Nmap</option>
                  </select>

                  {devices.length > 0 && (
                    <button
                      type="button"
                      onClick={downloadCsv}
                      className="flex items-center gap-1.5 px-3 py-1.5 bg-slate-900 hover:bg-slate-800 text-slate-200 border border-slate-800 text-xs rounded-lg transition-colors cursor-pointer"
                    >
                      <Download className="w-3.5 h-3.5" />
                      <span>Export CSV</span>
                    </button>
                  )}

                  {devices.length > 0 &&
                    (confirmClearInventory ? (
                      <div className="flex items-center gap-1.5">
                        <button
                          onClick={handleClearInventory}
                          className="px-2.5 py-1.5 bg-red-600 hover:bg-red-500 text-white text-xs font-medium rounded-lg transition-colors cursor-pointer"
                        >
                          Confirm Clear
                        </button>
                        <button
                          onClick={() => setConfirmClearInventory(false)}
                          className="px-2.5 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs rounded-lg transition-colors cursor-pointer"
                        >
                          Cancel
                        </button>
                      </div>
                    ) : (
                      <button
                        onClick={() => setConfirmClearInventory(true)}
                        className="px-3 py-1.5 bg-slate-900 hover:bg-slate-800 text-slate-300 border border-slate-800 text-xs rounded-lg transition-colors cursor-pointer"
                      >
                        Clear Inventory
                      </button>
                    ))}
                </div>
              </div>

              {/* Diagnostic notice if latest scan found 0 hosts */}
              {latestCompletedZeroScan &&
                latestCompletedZeroScan.logs.some((l) => l.level === "warn") && (
                  <div className="p-3.5 rounded-xl bg-amber-950/40 border border-amber-800/50 text-xs text-amber-200 flex items-start justify-between gap-4">
                    <div className="flex items-start gap-2.5">
                      <AlertCircle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
                      <div>
                        <div className="font-semibold text-amber-100">
                          Last scan ({latestCompletedZeroScan.targets.join(", ")}) found 0 hosts
                        </div>
                        <p className="text-amber-200/80 mt-0.5">
                          {latestCompletedZeroScan.logs.find((l) => l.level === "warn")?.message}
                        </p>
                      </div>
                    </div>
                    <button
                      onClick={() => setScanMode("agent")}
                      className="px-3 py-1.5 bg-amber-600 hover:bg-amber-500 text-white rounded-lg text-xs font-medium whitespace-nowrap shrink-0 cursor-pointer"
                    >
                      Switch to Local Agent
                    </button>
                  </div>
                )}

              {isLoading ? (
                <div className="flex-1 flex items-center justify-center border border-slate-800 rounded-xl bg-slate-900/30 text-xs text-slate-400">
                  Loading inventory...
                </div>
              ) : filteredDevices.length === 0 ? (
                <div className="flex-1 flex flex-col items-center justify-center border border-dashed border-slate-800 rounded-xl bg-slate-900/20 p-10 text-center">
                  <Server className="w-8 h-8 text-slate-600 mb-3" />
                  <h3 className="text-sm font-semibold text-white mb-1">
                    {devices.length === 0 ? "No devices discovered yet" : "No matching devices"}
                  </h3>
                  <p className="text-xs text-slate-400 max-w-md mb-5">
                    {devices.length === 0
                      ? "To discover devices on your private LAN (e.g. 10.x.x.x or 192.168.x.x), select Local LAN Agent on the left and run netvolt_agent.py on your machine. Or test Server Host against a public IP."
                      : "Adjust your search query or source filter to view discovered hosts."}
                  </p>
                  {devices.length === 0 && (
                    <div className="flex flex-wrap items-center justify-center gap-2.5">
                      <button
                        onClick={() => setScanMode("agent")}
                        className="px-4 py-2 bg-cyan-600 hover:bg-cyan-500 text-white rounded-lg text-xs font-medium transition-colors cursor-pointer"
                      >
                        Setup Local LAN Agent
                      </button>
                      {netContext?.clientPublicIp && (
                        <button
                          onClick={() => {
                            setScanMode("cloud");
                            setTargetsInput(netContext.clientPublicIp!);
                          }}
                          className="px-4 py-2 bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 rounded-lg text-xs font-medium transition-colors cursor-pointer"
                        >
                          Use Your Public IP ({netContext.clientPublicIp})
                        </button>
                      )}
                    </div>
                  )}
                </div>
              ) : (
                <div className="flex-1 overflow-auto rounded-xl border border-slate-800 bg-slate-900/40">
                  <table className="w-full text-left border-collapse">
                    <thead>
                      <tr className="border-b border-slate-800 bg-slate-900 text-[11px] font-semibold text-slate-400">
                        <th className="py-2.5 px-3.5">IP Address</th>
                        <th className="py-2.5 px-3.5">Hostname</th>
                        <th className="py-2.5 px-3.5">MAC / Vendor</th>
                        <th className="py-2.5 px-3.5">Open Ports</th>
                        <th className="py-2.5 px-3.5 text-right">RTT</th>
                        <th className="py-2.5 px-3.5">Discovery Method</th>
                        <th className="py-2.5 px-3.5 text-right">Action</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/70 text-xs">
                      {filteredDevices.map((dev) => (
                        <tr
                          key={dev.ip}
                          onClick={() => {
                            setSelectedDevice(dev);
                            setDeviceNotes(dev.notes || "");
                            setDeviceTags((dev.tags || []).join(", "));
                            setDeviceSaveMessage(null);
                          }}
                          className="hover:bg-slate-800/50 cursor-pointer transition-colors"
                        >
                          <td className="py-2.5 px-3.5 font-mono font-semibold text-white whitespace-nowrap">
                            {dev.ip}
                          </td>
                          <td className="py-2.5 px-3.5 font-mono text-slate-300 truncate max-w-[180px]">
                            {dev.hostname}
                          </td>
                          <td className="py-2.5 px-3.5">
                            <div className="font-mono text-slate-200">{dev.mac}</div>
                            <div className="text-[11px] text-slate-500 truncate max-w-[160px]">
                              {dev.vendor}
                            </div>
                          </td>
                          <td className="py-2.5 px-3.5 font-mono text-cyan-300">
                            {dev.open_ports.length > 0 ? (
                              <div className="flex flex-wrap gap-x-2 gap-y-0.5">
                                {dev.open_ports.slice(0, 4).map((p) => (
                                  <span key={p.port}>
                                    {p.port}/{p.name}
                                  </span>
                                ))}
                                {dev.open_ports.length > 4 && (
                                  <span className="text-slate-400">
                                    +{dev.open_ports.length - 4} more
                                  </span>
                                )}
                              </div>
                            ) : (
                              <span className="text-slate-500">None open</span>
                            )}
                          </td>
                          <td className="py-2.5 px-3.5 text-right font-mono text-slate-300 whitespace-nowrap">
                            {dev.latency_ms !== undefined ? `${dev.latency_ms.toFixed(1)} ms` : "—"}
                          </td>
                          <td className="py-2.5 px-3.5 font-mono text-slate-400 whitespace-nowrap">
                            {dev.source}
                          </td>
                          <td className="py-2.5 px-3.5 text-right whitespace-nowrap">
                            <button
                              onClick={(e) => {
                                e.stopPropagation();
                                setSelectedDevice(dev);
                                setDeviceNotes(dev.notes || "");
                                setDeviceTags((dev.tags || []).join(", "));
                                setDeviceSaveMessage(null);
                              }}
                              className="px-2.5 py-1 bg-slate-800 hover:bg-cyan-600 text-slate-200 hover:text-white rounded text-xs transition-colors cursor-pointer"
                            >
                              Details
                            </button>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          )}

          {/* Subnets Tab */}
          {activeTab === "subnets" && (
            <div className="flex-1 flex flex-col gap-4 overflow-auto">
              <div className="flex items-center justify-between">
                <div>
                  <h1 className="text-lg font-semibold text-white">Subnet Manager</h1>
                  <p className="text-xs text-slate-400">
                    Store CIDR networks, IP ranges, or single hosts for repeatable scans
                  </p>
                </div>
                <button
                  onClick={openAddSubnet}
                  className="flex items-center gap-1.5 px-3.5 py-2 bg-cyan-600 hover:bg-cyan-500 text-white rounded-lg text-xs font-medium transition-colors cursor-pointer"
                >
                  <Plus className="w-4 h-4" />
                  <span>Add Subnet</span>
                </button>
              </div>

              {subnets.length === 0 ? (
                <div className="flex-1 flex flex-col items-center justify-center border border-dashed border-slate-800 rounded-xl bg-slate-900/20 p-10 text-center">
                  <Layers className="w-8 h-8 text-slate-600 mb-3" />
                  <h3 className="text-sm font-semibold text-white mb-1">No subnets saved</h3>
                  <p className="text-xs text-slate-400 max-w-md mb-4">
                    Save frequently audited CIDR blocks (e.g. 10.10.102.0/24) or IP ranges (e.g.
                    192.168.1.1-192.168.1.50).
                  </p>
                  <button
                    onClick={openAddSubnet}
                    className="px-4 py-2 bg-cyan-600 hover:bg-cyan-500 text-white rounded-lg text-xs font-medium transition-colors cursor-pointer"
                  >
                    Create First Subnet
                  </button>
                </div>
              ) : (
                <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
                  {subnets.map((sub) => (
                    <div
                      key={sub.id}
                      className="bg-slate-900 border border-slate-800 rounded-xl p-4 flex flex-col justify-between gap-4"
                    >
                      <div>
                        <div className="flex items-start justify-between gap-2 mb-1">
                          <h3 className="text-sm font-semibold text-white">{sub.name}</h3>
                          <span className="font-mono text-xs text-cyan-400 shrink-0">
                            {sub.cidr}
                          </span>
                        </div>
                        <p className="text-xs text-slate-400">
                          {sub.description || "No description"}
                        </p>
                      </div>

                      <div className="flex items-center justify-between pt-3 border-t border-slate-800 text-xs">
                        <span className="text-slate-500 font-mono">
                          {new Date(sub.created_at).toLocaleDateString()}
                        </span>
                        <div className="flex items-center gap-2">
                          <button
                            onClick={() => {
                              setTargetsInput(sub.cidr);
                              setActiveTab("inventory");
                            }}
                            className="flex items-center gap-1 px-2.5 py-1 bg-cyan-600 hover:bg-cyan-500 text-white rounded text-xs font-medium transition-colors cursor-pointer"
                          >
                            <Play className="w-3 h-3" />
                            <span>Use Target</span>
                          </button>
                          <button
                            onClick={() => openEditSubnet(sub)}
                            className="p-1.5 bg-slate-800 hover:bg-slate-700 text-slate-300 rounded transition-colors cursor-pointer"
                            title="Edit subnet"
                          >
                            <Pencil className="w-3.5 h-3.5" />
                          </button>
                          {confirmDeleteSubnetId === sub.id ? (
                            <button
                              onClick={() => handleDeleteSubnet(sub.id)}
                              className="px-2 py-1 bg-red-600 hover:bg-red-500 text-white rounded text-xs font-medium cursor-pointer"
                            >
                              Delete?
                            </button>
                          ) : (
                            <button
                              onClick={() => setConfirmDeleteSubnetId(sub.id)}
                              className="p-1.5 bg-slate-800 hover:bg-red-600 text-slate-300 hover:text-white rounded transition-colors cursor-pointer"
                              title="Delete subnet"
                            >
                              <Trash2 className="w-3.5 h-3.5" />
                            </button>
                          )}
                        </div>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}

          {/* Scan History Tab */}
          {activeTab === "scans" && (
            <div className="flex-1 flex flex-col gap-4 overflow-hidden">
              <div>
                <h1 className="text-lg font-semibold text-white">Scan Execution History</h1>
                <p className="text-xs text-slate-400">
                  Real probe runs, host counts, and diagnostic logs
                </p>
              </div>

              {scans.length === 0 ? (
                <div className="flex-1 flex flex-col items-center justify-center border border-dashed border-slate-800 rounded-xl bg-slate-900/20 p-10 text-center">
                  <Clock className="w-8 h-8 text-slate-600 mb-3" />
                  <h3 className="text-sm font-semibold text-white mb-1">No scans executed yet</h3>
                  <p className="text-xs text-slate-400 max-w-md">
                    Run a scan from the left panel to inspect real probe progress and diagnostic logs.
                  </p>
                </div>
              ) : (
                <div className="flex-1 overflow-auto rounded-xl border border-slate-800 bg-slate-900/40">
                  <table className="w-full text-left border-collapse">
                    <thead>
                      <tr className="border-b border-slate-800 bg-slate-900 text-[11px] font-semibold text-slate-400">
                        <th className="py-2.5 px-3.5">Scan ID</th>
                        <th className="py-2.5 px-3.5">Targets</th>
                        <th className="py-2.5 px-3.5">Methods</th>
                        <th className="py-2.5 px-3.5">Status</th>
                        <th className="py-2.5 px-3.5 text-right">Checked / Found</th>
                        <th className="py-2.5 px-3.5">Started</th>
                        <th className="py-2.5 px-3.5 text-right">Logs</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/70 text-xs">
                      {scans.map((scan) => {
                        const isExpanded = expandedScanId === scan.id;
                        return (
                          <React.Fragment key={scan.id}>
                            <tr className="hover:bg-slate-800/40 transition-colors">
                              <td className="py-2.5 px-3.5 font-mono text-cyan-400 whitespace-nowrap">
                                {scan.id}
                              </td>
                              <td className="py-2.5 px-3.5 font-mono text-slate-200">
                                {scan.targets.join(", ")}
                              </td>
                              <td className="py-2.5 px-3.5 font-mono text-slate-400">
                                {scan.methods.join(" · ")}
                              </td>
                              <td className="py-2.5 px-3.5 whitespace-nowrap">
                                <span
                                  className={`font-medium ${
                                    scan.status === "completed"
                                      ? "text-emerald-400"
                                      : scan.status === "running"
                                      ? "text-cyan-400"
                                      : scan.status === "cancelled"
                                      ? "text-amber-400"
                                      : "text-red-400"
                                  }`}
                                >
                                  {scan.status.charAt(0).toUpperCase() + scan.status.slice(1)} (
                                  {scan.progress}%)
                                </span>
                              </td>
                              <td className="py-2.5 px-3.5 text-right font-mono text-slate-200 whitespace-nowrap">
                                {scan.hosts_scanned}/{scan.resolved_host_count} ·{" "}
                                <span className="text-white font-semibold">
                                  {scan.devices_found} up
                                </span>
                              </td>
                              <td className="py-2.5 px-3.5 font-mono text-slate-400 whitespace-nowrap">
                                {new Date(scan.created_at).toLocaleString()}
                              </td>
                              <td className="py-2.5 px-3.5 text-right whitespace-nowrap">
                                <button
                                  onClick={() =>
                                    setExpandedScanId(isExpanded ? null : scan.id)
                                  }
                                  className="px-2.5 py-1 bg-slate-800 hover:bg-slate-700 text-slate-200 rounded text-xs transition-colors cursor-pointer"
                                >
                                  {isExpanded ? "Hide Logs" : `Logs (${scan.logs.length})`}
                                </button>
                              </td>
                            </tr>
                            {isExpanded && (
                              <tr className="bg-slate-950/90">
                                <td colSpan={7} className="p-4">
                                  <div className="flex items-center gap-2 text-xs font-medium text-slate-300 mb-2">
                                    <Terminal className="w-3.5 h-3.5 text-cyan-400" />
                                    <span>Execution Log · {scan.stage}</span>
                                  </div>
                                  <div className="bg-slate-950 border border-slate-800 rounded-lg p-3 max-h-48 overflow-y-auto font-mono text-[11px] flex flex-col gap-1">
                                    {scan.logs.map((entry, idx) => (
                                      <div key={idx} className="flex items-start gap-2">
                                        <span className="text-slate-600 shrink-0">
                                          {new Date(entry.timestamp).toLocaleTimeString()}
                                        </span>
                                        <span
                                          className={
                                            entry.level === "error"
                                              ? "text-red-400"
                                              : entry.level === "warn"
                                              ? "text-amber-400"
                                              : "text-slate-300"
                                          }
                                        >
                                          [{entry.level.toUpperCase()}] {entry.message}
                                        </span>
                                      </div>
                                    ))}
                                  </div>
                                </td>
                              </tr>
                            )}
                          </React.Fragment>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          )}

          {/* AI Network Security Advisor Tab */}
          {activeTab === "ai" && (
            <div className="flex-1 flex flex-col gap-4 overflow-auto">
              <div className="bg-slate-900 border border-slate-800 rounded-xl p-6 flex flex-col gap-4">
                <div className="flex flex-wrap items-center justify-between gap-4">
                  <div>
                    <h2 className="text-base font-semibold text-white">Security & Port Audit</h2>
                    <p className="text-xs text-slate-400 mt-0.5">
                      Analyzes your real scanned device inventory, open ports, and service banners.
                    </p>
                  </div>
                  <button
                    onClick={runAiAnalysis}
                    disabled={isAiLoading || devices.length === 0}
                    className="flex items-center gap-2 px-4 py-2 bg-cyan-600 hover:bg-cyan-500 text-white rounded-lg text-xs font-medium transition-colors disabled:opacity-50 disabled:cursor-not-allowed cursor-pointer"
                  >
                    {isAiLoading ? (
                      <RefreshCw className="w-3.5 h-3.5 animate-spin" />
                    ) : (
                      <Sparkles className="w-3.5 h-3.5" />
                    )}
                    <span>{isAiLoading ? "Analyzing Inventory..." : "Analyze Scanned Devices"}</span>
                  </button>
                </div>

                {aiError && (
                  <div className="flex items-start gap-2 p-3 rounded-lg bg-red-950/60 border border-red-800/60 text-xs text-red-200">
                    <AlertCircle className="w-4 h-4 text-red-400 shrink-0 mt-0.5" />
                    <span>{aiError}</span>
                  </div>
                )}

                {aiAnalysis ? (
                  <div className="p-5 bg-slate-950 border border-slate-800 rounded-xl text-xs text-slate-200 leading-relaxed whitespace-pre-wrap">
                    {aiAnalysis}
                  </div>
                ) : (
                  !isAiLoading && (
                    <div className="text-center py-12 text-xs text-slate-500 border border-dashed border-slate-800 rounded-xl">
                      {devices.length === 0
                        ? "Scan at least one host first so there is real inventory data to audit."
                        : "Click 'Analyze Scanned Devices' to generate a security assessment of your discovered hosts."}
                    </div>
                  )
                )}
              </div>
            </div>
          )}
        </main>
      </div>

      {/* Device Detail Modal */}
      {selectedDevice && (
        <div className="fixed inset-0 z-50 bg-slate-950/80 backdrop-blur-sm flex items-center justify-center p-4">
          <div className="bg-slate-900 border border-slate-800 rounded-xl w-full max-w-2xl max-h-[90vh] overflow-y-auto shadow-2xl flex flex-col">
            <div className="flex items-center justify-between px-6 py-4 border-b border-slate-800">
              <div>
                <h3 className="text-base font-bold text-white font-mono">{selectedDevice.ip}</h3>
                <p className="text-xs text-slate-400 font-mono">
                  {selectedDevice.hostname} · {selectedDevice.source}
                </p>
              </div>
              <div className="flex items-center gap-2">
                <button
                  onClick={() => handleDeleteDevice(selectedDevice.ip)}
                  className="px-2.5 py-1.5 bg-slate-800 hover:bg-red-600 text-slate-300 hover:text-white rounded-lg text-xs transition-colors cursor-pointer"
                >
                  Remove Host
                </button>
                <button
                  onClick={() => setSelectedDevice(null)}
                  className="p-1.5 hover:bg-slate-800 rounded-lg text-slate-400 hover:text-white cursor-pointer"
                >
                  <X className="w-4 h-4" />
                </button>
              </div>
            </div>

            <div className="p-6 flex flex-col gap-5">
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-4 border-b border-slate-800 pb-5 text-xs">
                <div>
                  <span className="text-slate-500 block mb-1">MAC Address</span>
                  <span className="font-mono text-slate-100">{selectedDevice.mac}</span>
                  <div className="text-slate-400 mt-0.5">{selectedDevice.vendor}</div>
                </div>
                <div>
                  <span className="text-slate-500 block mb-1">Latency (ICMP)</span>
                  <span className="font-mono text-slate-100">
                    {selectedDevice.latency_ms !== undefined
                      ? `${selectedDevice.latency_ms.toFixed(2)} ms`
                      : "Not measured"}
                  </span>
                </div>
                <div>
                  <span className="text-slate-500 block mb-1">Last Seen</span>
                  <span className="font-mono text-slate-100">
                    {new Date(selectedDevice.last_seen).toLocaleString()}
                  </span>
                </div>
              </div>

              <div>
                <h4 className="text-xs font-semibold text-slate-300 mb-2">
                  Open Ports ({selectedDevice.open_ports.length})
                </h4>
                {selectedDevice.open_ports.length === 0 ? (
                  <p className="text-xs text-slate-500">No open TCP ports detected in scanned range.</p>
                ) : (
                  <div className="border border-slate-800 rounded-lg overflow-hidden">
                    <table className="w-full text-left text-xs">
                      <thead className="bg-slate-950 text-slate-400 border-b border-slate-800">
                        <tr>
                          <th className="py-2 px-3">Port</th>
                          <th className="py-2 px-3">Service</th>
                          <th className="py-2 px-3">Detected Product / Banner</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-800 bg-slate-950/40">
                        {selectedDevice.open_ports.map((p) => (
                          <tr key={`${p.protocol}-${p.port}`}>
                            <td className="py-2 px-3 font-mono text-cyan-300">
                              {p.port}/{p.protocol}
                            </td>
                            <td className="py-2 px-3 font-mono text-slate-200">{p.name}</td>
                            <td className="py-2 px-3 font-mono text-slate-400 truncate max-w-[260px]">
                              {p.product || "—"}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>

              {selectedDevice.snmp && (
                <div>
                  <h4 className="text-xs font-semibold text-slate-300 mb-2">
                    SNMP MIB-II System Information
                  </h4>
                  <div className="bg-slate-950 border border-slate-800 rounded-lg p-3.5 font-mono text-xs flex flex-col gap-1.5">
                    {selectedDevice.snmp.sysName && (
                      <div className="flex justify-between gap-4">
                        <span className="text-slate-500">sysName</span>
                        <span className="text-white">{selectedDevice.snmp.sysName}</span>
                      </div>
                    )}
                    {selectedDevice.snmp.sysLocation && (
                      <div className="flex justify-between gap-4">
                        <span className="text-slate-500">sysLocation</span>
                        <span className="text-slate-200">{selectedDevice.snmp.sysLocation}</span>
                      </div>
                    )}
                    {selectedDevice.snmp.sysUpTime && (
                      <div className="flex justify-between gap-4">
                        <span className="text-slate-500">sysUpTime</span>
                        <span className="text-cyan-400">{selectedDevice.snmp.sysUpTime}</span>
                      </div>
                    )}
                    {selectedDevice.snmp.sysDescr && (
                      <div className="pt-2 border-t border-slate-800 text-slate-400">
                        {selectedDevice.snmp.sysDescr}
                      </div>
                    )}
                  </div>
                </div>
              )}

              <div className="pt-4 border-t border-slate-800 flex flex-col gap-3">
                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1">
                    Tags (comma separated)
                  </label>
                  <input
                    type="text"
                    value={deviceTags}
                    onChange={(e) => setDeviceTags(e.target.value)}
                    placeholder="gateway, prod, linux"
                    className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs text-slate-100 font-mono focus:outline-none focus:border-cyan-500"
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1">Notes</label>
                  <textarea
                    rows={2}
                    value={deviceNotes}
                    onChange={(e) => setDeviceNotes(e.target.value)}
                    placeholder="Operator notes for this host..."
                    className="w-full bg-slate-950 border border-slate-800 rounded-lg p-2.5 text-xs text-slate-100 focus:outline-none focus:border-cyan-500 resize-none"
                  />
                </div>
                <div className="flex items-center justify-end gap-3">
                  {deviceSaveMessage && (
                    <span className="flex items-center gap-1 text-xs text-emerald-400">
                      <CheckCircle2 className="w-3.5 h-3.5" />
                      {deviceSaveMessage}
                    </span>
                  )}
                  <button
                    onClick={saveDeviceMetadata}
                    className="px-4 py-2 bg-cyan-600 hover:bg-cyan-500 text-white rounded-lg text-xs font-medium transition-colors cursor-pointer"
                  >
                    Save Notes
                  </button>
                </div>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Add / Edit Subnet Modal */}
      {isSubnetModalOpen && (
        <div className="fixed inset-0 z-50 bg-slate-950/80 backdrop-blur-sm flex items-center justify-center p-4">
          <div className="bg-slate-900 border border-slate-800 rounded-xl w-full max-w-md p-6 shadow-2xl flex flex-col gap-4">
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <h3 className="text-sm font-semibold text-white">
                {editingSubnetId ? "Edit Subnet" : "Add Subnet"}
              </h3>
              <button
                onClick={() => setIsSubnetModalOpen(false)}
                className="p-1 hover:bg-slate-800 rounded text-slate-400 hover:text-white cursor-pointer"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <form onSubmit={handleSaveSubnet} className="flex flex-col gap-3.5">
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1">Name</label>
                <input
                  type="text"
                  value={subnetName}
                  onChange={(e) => setSubnetName(e.target.value)}
                  placeholder="e.g. Office LAN"
                  className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs text-slate-100 focus:outline-none focus:border-cyan-500"
                  required
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1">
                  CIDR, IP Range, or Host
                </label>
                <input
                  type="text"
                  value={subnetCidr}
                  onChange={(e) => setSubnetCidr(e.target.value)}
                  placeholder="10.10.102.0/24 or 192.168.1.1-192.168.1.50"
                  className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs text-slate-100 font-mono focus:outline-none focus:border-cyan-500"
                  required
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1">Description</label>
                <textarea
                  rows={2}
                  value={subnetDesc}
                  onChange={(e) => setSubnetDesc(e.target.value)}
                  placeholder="Optional description..."
                  className="w-full bg-slate-950 border border-slate-800 rounded-lg p-2.5 text-xs text-slate-100 focus:outline-none focus:border-cyan-500 resize-none"
                />
              </div>

              {subnetError && (
                <div className="flex items-start gap-2 p-2.5 rounded-lg bg-red-950/60 border border-red-800/60 text-xs text-red-200">
                  <AlertCircle className="w-4 h-4 text-red-400 shrink-0 mt-0.5" />
                  <span>{subnetError}</span>
                </div>
              )}

              <div className="flex justify-end gap-2 pt-2">
                <button
                  type="button"
                  onClick={() => setIsSubnetModalOpen(false)}
                  className="px-4 py-2 bg-slate-800 hover:bg-slate-700 text-slate-300 rounded-lg text-xs font-medium transition-colors cursor-pointer"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  className="px-4 py-2 bg-cyan-600 hover:bg-cyan-500 text-white rounded-lg text-xs font-medium transition-colors cursor-pointer"
                >
                  Save Subnet
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
