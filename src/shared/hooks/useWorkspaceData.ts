import { useCallback, useEffect, useRef, useState } from "react";
import { ApiError, ApiErrorKind, apiFetch, setAuthToken, setOnUnauthorized } from "../api/client";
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

function asArray<T>(value: unknown): T[] {
  return Array.isArray(value) ? (value as T[]) : [];
}

export function useWorkspaceData() {
  const [toasts, setToasts] = useState<ToastMessage[]>([]);
  const [collectorOnline, setCollectorOnline] = useState(true);
  const [apiError, setApiError] = useState<{ kind: ApiErrorKind; message: string } | null>(null);
  const [commandPaletteOpen, setCommandPaletteOpen] = useState(false);

  const refreshGenRef = useRef(0);
  const refreshAbortRef = useRef<AbortController | null>(null);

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

  useEffect(() => {
    setOnUnauthorized(() => {
      setAuthToken(null);
      setAuthState((prev) => ({
        ...prev,
        checked: true,
        authenticated: false,
        username: null,
      }));
      setApiError({ kind: "unauthorized", message: "Session expired. Sign in again." });
    });
    return () => setOnUnauthorized(null);
  }, []);

  const refreshAll = useCallback(async () => {
    refreshAbortRef.current?.abort();
    const controller = new AbortController();
    refreshAbortRef.current = controller;
    const gen = ++refreshGenRef.current;

    try {
      const authRes = await apiFetch("/api/auth/status", { signal: controller.signal });
      if (gen !== refreshGenRef.current) return;

      const derivedRole: "admin" | "viewer" = !authRes.requires_auth
        ? "admin"
        : authRes.user?.role === "viewer"
        ? "viewer"
        : "admin";
      setAuthState({
        checked: true,
        authenticated: Boolean(authRes.authenticated),
        needs_admin_setup: Boolean(authRes.needs_admin_setup),
        requires_auth: Boolean(authRes.requires_auth),
        using_default_password: Boolean(authRes.using_default_password),
        username: authRes.user?.username || null,
        userRole: derivedRole,
      });
      setCollectorOnline(true);
      setApiError(null);
      if (authRes.vault) setVaultStatus(authRes.vault);
      if (!authRes.authenticated) return;

      const settled = await Promise.allSettled([
        apiFetch("/api/topology", { signal: controller.signal }),
        apiFetch("/api/subnets", { signal: controller.signal }),
        apiFetch("/api/scans", { signal: controller.signal }),
        apiFetch("/api/changes", { signal: controller.signal }),
        apiFetch("/api/capabilities", { signal: controller.signal }),
        derivedRole === "admin"
          ? apiFetch("/api/credentials", { signal: controller.signal })
          : Promise.resolve({ profiles: [] }),
        apiFetch("/api/schedules", { signal: controller.signal }),
        apiFetch("/api/network-context", { signal: controller.signal }),
      ]);

      if (gen !== refreshGenRef.current || controller.signal.aborted) return;

      const [topoR, subsR, scnsR, chgR, capsR, credsR, schsR, netCtxR] = settled;

      for (const item of settled) {
        if (item.status === "rejected" && item.reason instanceof ApiError && item.reason.kind === "unauthorized") {
          setAuthToken(null);
          setAuthState((prev) => ({ ...prev, checked: true, authenticated: false, username: null }));
          setApiError({ kind: "unauthorized", message: item.reason.message });
          return;
        }
      }

      const anyNetworkFail = settled.some(
        (item) => item.status === "rejected" && item.reason instanceof ApiError && item.reason.kind === "network"
      );
      setCollectorOnline(!anyNetworkFail);

      const firstError = settled.find(
        (item): item is PromiseRejectedResult =>
          item.status === "rejected" && item.reason?.name !== "AbortError"
      );
      if (firstError) {
        const err = firstError.reason;
        setApiError({
          kind: err instanceof ApiError ? err.kind : "server",
          message: err?.message || "Partial workspace refresh failed",
        });
      }

      if (topoR.status === "fulfilled" && topoR.value && typeof topoR.value === "object") {
        const topo = topoR.value;
        setAssets(asArray(topo.assets));
        setLinks(asArray(topo.links));
        setInterfaces(asArray(topo.interfaces));
        setVlans(asArray(topo.vlans));
        setStpBridges(asArray(topo.stpBridges));
        setIpRoutes(asArray(topo.ipRoutes));
        setRoutingPeers(asArray(topo.routingPeers));
        setL3Subnets(asArray(topo.l3Subnets));
      }
      if (subsR.status === "fulfilled") setSubnets(asArray(subsR.value));
      if (scnsR.status === "fulfilled") setScans(asArray(scnsR.value));
      if (chgR.status === "fulfilled") setChanges(asArray(chgR.value));
      if (capsR.status === "fulfilled" && capsR.value && typeof capsR.value === "object") {
        setCapabilities(asArray(capsR.value.capabilities));
        setWinrmMatrix(capsR.value.winrmMatrix || null);
      }
      if (credsR.status === "fulfilled" && credsR.value && typeof credsR.value === "object") {
        setCredentials(asArray(credsR.value.profiles));
      }
      if (schsR.status === "fulfilled") setSchedules(asArray(schsR.value));
      if (netCtxR.status === "fulfilled" && netCtxR.value && typeof netCtxR.value === "object") {
        setHostInterfaces(asArray(netCtxR.value.interfaces));
        setSuggestedTargets(asArray(netCtxR.value.suggestedTargets));
        setIsCloudContainer(Boolean(netCtxR.value.isCloudContainer));
      }
    } catch (err: any) {
      if (err?.name === "AbortError" || gen !== refreshGenRef.current) return;
      if (err instanceof ApiError) {
        setApiError({ kind: err.kind, message: err.message });
        setCollectorOnline(err.kind !== "network");
      } else {
        setCollectorOnline(false);
      }
    }
  }, []);

  useEffect(() => {
    void refreshAll();
    return () => {
      refreshAbortRef.current?.abort();
    };
  }, [refreshAll]);

  // Real-time SSE live scan updates via single-use ticket with bounded exponential backoff
  useEffect(() => {
    if (!authState.checked || !authState.authenticated) return;
    let es: EventSource | null = null;
    let retryTimer: number | null = null;
    let cancelled = false;
    let backoffMs = 1000;

    const scheduleReconnect = () => {
      if (cancelled || retryTimer !== null) return;
      const delay = backoffMs;
      backoffMs = Math.min(30_000, backoffMs * 2);
      retryTimer = window.setTimeout(() => {
        retryTimer = null;
        void connectSse();
      }, delay);
    };

    const connectSse = async () => {
      if (cancelled) return;
      try {
        const ticketRes = await apiFetch("/api/auth/sse-ticket", { method: "POST" });
        if (cancelled || !ticketRes?.ticket) return;
        es = new EventSource(`/api/scans/stream?ticket=${encodeURIComponent(ticketRes.ticket)}`);
        es.onopen = () => {
          backoffMs = 1000;
        };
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
        es.onerror = () => {
          if (es) {
            es.close();
            es = null;
          }
          scheduleReconnect();
        };
      } catch (err: any) {
        if (err instanceof ApiError && err.kind === "unauthorized") {
          return;
        }
        scheduleReconnect();
      }
    };

    void connectSse();

    return () => {
      cancelled = true;
      if (retryTimer !== null) {
        window.clearTimeout(retryTimer);
        retryTimer = null;
      }
      if (es) es.close();
    };
  }, [authState.checked, authState.authenticated, refreshAll]);

  const signIn = useCallback(
    async (username: string, password: string) => {
      const endpoint = authState.needs_admin_setup ? "/api/auth/setup" : "/api/auth/login";
      await apiFetch(endpoint, {
        method: "POST",
        body: JSON.stringify({ username, password }),
      });
      setAuthToken(null);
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
    apiError,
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
