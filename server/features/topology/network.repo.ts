import { SqliteDriver } from "../../core/db/sqliteDriver.js";
import {
  ArpEntry,
  AssetInterface,
  FdbEntry,
  IpRouteEntry,
  L3SubnetSummary,
  RoutingPeer,
  StpBridgeInfo,
  TopologyLink,
  TopologyLinkType,
  TopologyProtocol,
  TrafficActivityPoint,
  VlanDefinition,
} from "../../core/types/domain.js";
import { NetworkInterfacesRepo } from "./network.interfaces.repo.js";
import { NetworkL2Repo } from "./network.l2.repo.js";
import { NetworkL3Repo } from "./network.l3.repo.js";

export class NetworkRepo {
  private interfacesRepo: NetworkInterfacesRepo;
  private l2Repo: NetworkL2Repo;
  private l3Repo: NetworkL3Repo;

  constructor(db: SqliteDriver) {
    this.interfacesRepo = new NetworkInterfacesRepo(db);
    this.l2Repo = new NetworkL2Repo(db, this.interfacesRepo);
    this.l3Repo = new NetworkL3Repo(db, this.interfacesRepo);
  }

  listInterfaces(assetId?: string): AssetInterface[] {
    return this.interfacesRepo.listInterfaces(assetId);
  }

  upsertInterfaces(
    assetId: string,
    items: Array<Omit<AssetInterface, "id" | "asset_id" | "last_seen">>
  ): void {
    this.interfacesRepo.upsertInterfaces(assetId, items);
  }

  markUplinkInterfaces(interfaceIds: string[]): void {
    this.interfacesRepo.markUplinkInterfaces(interfaceIds);
  }

  listSnmpTrafficSeries(hours = 24): TrafficActivityPoint[] {
    return this.interfacesRepo.listSnmpTrafficSeries(hours);
  }

  upsertFdbEntries(
    switchAssetId: string,
    entries: Array<{
      if_index: number | null;
      port_name: string;
      mac_address: string;
      vlan_id: number | null;
    }>,
    staleAfterScans = 3
  ): void {
    this.l2Repo.upsertFdbEntries(switchAssetId, entries, staleAfterScans);
  }

  listFdbEntries(switchAssetId?: string): FdbEntry[] {
    return this.l2Repo.listFdbEntries(switchAssetId);
  }

  listTopologyLinks(): TopologyLink[] {
    return this.l2Repo.listTopologyLinks();
  }

  upsertTopologyLink(input: {
    source_asset_id: string;
    source_interface_id?: string | null;
    source_port_name: string;
    target_asset_id: string;
    target_interface_id?: string | null;
    target_port_name: string;
    protocol: TopologyProtocol;
    link_type: TopologyLinkType;
    confidence: number;
    notes?: string;
  }): TopologyLink {
    return this.l2Repo.upsertTopologyLink(input);
  }

  deleteTopologyLink(id: string): boolean {
    return this.l2Repo.deleteTopologyLink(id);
  }

  upsertVlans(
    assetId: string,
    vlans: Array<Omit<VlanDefinition, "id" | "asset_id" | "last_seen">>
  ): void {
    this.l2Repo.upsertVlans(assetId, vlans);
  }

  listVlans(assetId?: string): VlanDefinition[] {
    return this.l2Repo.listVlans(assetId);
  }

  upsertStpBridge(
    assetId: string,
    bridge: Omit<StpBridgeInfo, "asset_id" | "last_seen">
  ): void {
    this.l2Repo.upsertStpBridge(assetId, bridge);
  }

  listStpBridges(assetId?: string): StpBridgeInfo[] {
    return this.l2Repo.listStpBridges(assetId);
  }

  upsertArpEntries(
    routerAssetId: string,
    entries: Array<{ ip_address: string; mac_address: string; interface_name: string }>,
    staleAfterScans = 3
  ): void {
    this.l3Repo.upsertArpEntries(routerAssetId, entries, staleAfterScans);
  }

  listArpEntries(): ArpEntry[] {
    return this.l3Repo.listArpEntries();
  }

  upsertIpRoutes(
    assetId: string,
    routes: Array<Omit<IpRouteEntry, "id" | "asset_id" | "stale" | "last_seen">>,
    staleAfterScans = 3
  ): void {
    this.l3Repo.upsertIpRoutes(assetId, routes, staleAfterScans);
  }

  listIpRoutes(assetId?: string): IpRouteEntry[] {
    return this.l3Repo.listIpRoutes(assetId);
  }

  upsertRoutingPeers(
    assetId: string,
    peers: Array<Omit<RoutingPeer, "id" | "asset_id" | "stale" | "last_seen">>
  ): void {
    this.l3Repo.upsertRoutingPeers(assetId, peers);
  }

  listRoutingPeers(assetId?: string): RoutingPeer[] {
    return this.l3Repo.listRoutingPeers(assetId);
  }

  listL3Subnets(): L3SubnetSummary[] {
    return this.l3Repo.listL3Subnets();
  }

  purgeStaleRecords(purgeAfterDays: number): { deletedFdb: number; deletedArp: number; deletedLinks: number } {
    return this.l3Repo.purgeStaleRecords(purgeAfterDays);
  }
}
