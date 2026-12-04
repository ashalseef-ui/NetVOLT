import { useCallback, useEffect, useState } from "react";
import { apiFetch, setAuthToken } from "../api/client";
import { ToastMessage } from "../components/ToastContainer";
import {
  Asset,
  AssetInterface,
  ChangeEvent,
  CredentialSummary,
  IpRouteEntry,
  L3SubnetSummary,
  LocalInterfaceInfo,
  RoutingPeer,
  ScanSchedule,
  ScanTask,
  ScannerCapability,
  StpBridgeInfo,
  Subnet,
  TopologyLink,
  VlanDefinition,
} from "../types/netvolt";

export interface AuthState {
  checked: boolean;
  authenticated: boolean;
  needs_admin_setup: boolean;
  requires_auth: boolean;
  using_default_password: boolean;
  username: string | null;
  userRole: "admin" | "viewer";
}

export interface VaultStatusState {
  protection_mode: "master_key" | "device_cipher" | "obfuscated";
  master_unlocked: boolean;
  message: string;
}

export function useWorkspaceData() {
  const [toasts, setToasts] = useState<ToastMessage[]>([]);
  const [collectorOnline, setCollectorOnline] = useState(true);
  const [commandPaletteOpen, setCommandPaletteOpen] = useState(false);

  const dismissToast = useCallback((id: string) => {
    setToasts((prev) => prev.filter((t) => t.id !== id));
  }, []);

  const addToast = useCallback((toast: Omit<ToastMessage, "id">) => {
    const id = `toast-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`;
    setToasts((prev) => [{ id, ...toast }, ...prev].slice(0, 4));
    window.setTimeout(() => {
      setToasts((prev) => prev.filter((t) => t.id !== id));
    }, 4500);
  }, []);

  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setCommandPaletteOpen((prev) => !prev);
      }
    };
    window.addEventListener("keydown", handleKeyDown);
    return () => window.removeEventListener("keydown", handleKeyDown);
  }, []);

  const [authState, setAuthState] = useState<AuthState>({
    checked: false,
    authenticated: false,
    needs_admin_setup: false,
    requires_auth: true,
    using_default_password: false,
    username: null,
    userRole: "admin",
  });

  const [assets, setAssets] = useState<Asset[]>([]);
  const [links, setLinks] = useState<TopologyLink[]>([]);
  const [interfaces, setInterfaces] = useState<AssetInterface[]>([]);
  const [vlans, setVlans] = useState<VlanDefinition[]>([]);
  const [stpBridges, setStpBridges] = useState<StpBridgeInfo[]>([]);
  const [ipRoutes, setIpRoutes] = useState<IpRouteEntry[]>([]);
  const [routingPeers, setRoutingPeers] = useState<RoutingPeer[]>([]);
  const [l3Subnets, setL3Subnets] = useState<L3SubnetSummary[]>([]);
  const [subnets, setSubnets] = useState<Subnet[]>([]);
  const [scans, setScans] = useState<ScanTask[]>([]);
  const [changes, setChanges] = useState<ChangeEvent[]>([]);
  const [capabilities, setCapabilities] = useState<ScannerCapability[]>([]);
  const [winrmMatrix, setWinrmMatrix] = useState<{
    hostOs: string;
    supportedModes: string[];
    notes: string;
  } | null>(null);
  const [credentials, setCredentials] = useState<CredentialSummary[]>([]);
  const [schedules, setSchedules] = useState<ScanSchedule[]>([]);
  const [hostInterfaces, setHostInterfaces] = useState<LocalInterfaceInfo[]>([]);
  const [suggestedTargets, setSuggestedTargets] = useState<string[]>([]);
  const [isCloudContainer, setIsCloudContainer] = useState(false);
  const [vaultStatus, setVaultStatus] = useState<VaultStatusState>({
    protection_mode: "device_cipher",
    master_unlocked: true,
    message: "Loading vault status...",
  });

  const refreshAll = useCallback(async () => {
    try {
      const authRes = await apiFetch("/api/auth/status");
      const derivedRole: "admin" | "viewer" = !authRes.requires_auth
        ? "admin"
        : authRes.user?.role === "viewer"
        ? "viewer"
        : "admin";
      setAuthState({
        checked: true,
        authenticated: authRes.authenticated,
        needs_admin_setup: authRes.needs_admin_setup,
        requires_auth: authRes.requires_auth,
        using_default_password: Boolean(authRes.using_default_password),
        username: authRes.user?.username || null,
        userRole: derivedRole,
      });
      setCollectorOnline(true);
      if (authRes.vault) setVaultStatus(authRes.vault);
      if (!authRes.authenticated) return;

      const [topo, subs, scns, chg, caps, creds, schs, netCtx] = await Promise.all([
        apiFetch("/api/topology"),
        apiFetch("/api/subnets"),
        apiFetch("/api/scans"),
        apiFetch("/api/changes"),
        apiFetch("/api/capabilities"),
        derivedRole === "admin" ? apiFetch("/api/credentials") : Promise.resolve({ profiles: [] }),
        apiFetch("/api/schedules"),
        apiFetch("/api/network-context"),
      ]);

      setAssets(topo.assets || []);
      setLinks(topo.links || []);
      setInterfaces(topo.interfaces || []);
      setVlans(topo.vlans || []);
      setStpBridges(topo.stpBridges || []);
      setIpRoutes(topo.ipRoutes || []);
      setRoutingPeers(topo.routingPeers || []);
      setL3Subnets(topo.l3Subnets || []);
      setSubnets(subs || []);
      setScans(scns || []);
      setChanges(chg || []);
      setCapabilities(caps.capabilities || []);
      setWinrmMatrix(caps.winrmMatrix || null);
      setCredentials(creds.profiles || []);
      setSchedules(schs || []);
      setHostInterfaces(netCtx.interfaces || []);
      setSuggestedTargets(netCtx.suggestedTargets || []);
      setIsCloudContainer(Boolean(netCtx.isCloudContainer));
    } catch {
      setCollectorOnline(false);
    }
  }, []);

  useEffect(() => {
    void refreshAll();
  }, [refreshAll]);

  // Real-time SSE live scan updates via single-use ticket (no token in URL)
  useEffect(() => {
    if (!authState.checked || !authState.authenticated) return;
    let es: EventSource | null = null;
    let cancelled = false;

    const connectSse = async () => {
      try {
        const ticketRes = await apiFetch("/api/auth/sse-ticket", { method: "POST" });
        if (cancelled || !ticketRes?.ticket) return;
        es = new EventSource(`/api/scans/stream?ticket=${encodeURIComponent(ticketRes.ticket)}`);
        es.addEventListener("scan", (ev) => {
          try {
            const updated = JSON.parse((ev as MessageEvent).data) as ScanTask;
            setScans((prev) => {
              const idx = prev.findIndex((s) => s.id === updated.id);
              if (idx === -1) return [updated, ...prev];
              const copy = [...prev];
              copy[idx] = updated;
              return copy;
            });
            if (updated.status === "completed") {
              void refreshAll();
            }
          } catch {
            // ignore parse errors
          }
        });
      } catch {
        // ignore sse connection errors
      }
    };

    void connectSse();

    return () => {
      cancelled = true;
      if (es) es.close();
    };
  }, [authState.checked, authState.authenticated, refreshAll]);

  const signIn = useCallback(
    async (username: string, password: string) => {
      const endpoint = authState.needs_admin_setup ? "/api/auth/setup" : "/api/auth/login";
      const res = await apiFetch(endpoint, {
        method: "POST",
        body: JSON.stringify({ username, password }),
      });
      setAuthToken(res.token);
      await refreshAll();
    },
    [authState.needs_admin_setup, refreshAll]
  );

  const signOut = useCallback(async () => {
    try {
      await apiFetch("/api/auth/logout", { method: "POST" });
    } catch {
      // ignore
    }
    setAuthToken(null);
    await refreshAll();
  }, [refreshAll]);

  return {
    toasts,
    addToast,
    dismissToast,
    collectorOnline,
    commandPaletteOpen,
    setCommandPaletteOpen,
    authState,
    vaultStatus,
    assets,
    links,
    interfaces,
    vlans,
    stpBridges,
    ipRoutes,
    routingPeers,
    l3Subnets,
    subnets,
    scans,
    changes,
    capabilities,
    winrmMatrix,
    credentials,
    schedules,
    hostInterfaces,
    suggestedTargets,
    isCloudContainer,
    refreshAll,
    signIn,
    signOut,
  };
}
