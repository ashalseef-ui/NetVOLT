import fs from "fs";
import path from "path";
import { Device, ScanTask, Subnet } from "./types.js";

interface PersistedState {
  subnets: Subnet[];
  devices: Device[];
  scans: ScanTask[];
}

const DATA_DIR = path.resolve(process.cwd(), "data");
const STORE_PATH = path.join(DATA_DIR, "netvolt-store.json");

class NetvoltStore {
  public subnets: Subnet[] = [];
  public devices: Map<string, Device> = new Map();
  public scans: ScanTask[] = [];

  constructor() {
    this.load();
  }

  private load() {
    try {
      if (fs.existsSync(STORE_PATH)) {
        const raw = fs.readFileSync(STORE_PATH, "utf8");
        const parsed = JSON.parse(raw) as Partial<PersistedState>;
        this.subnets = Array.isArray(parsed.subnets) ? parsed.subnets : [];
        this.devices = new Map(
          Array.isArray(parsed.devices) ? parsed.devices.map((d) => [d.ip, d]) : []
        );
        this.scans = Array.isArray(parsed.scans)
          ? parsed.scans.map((s) =>
              s.status === "running"
                ? {
                    ...s,
                    status: "failed",
                    stage: "Interrupted by server restart",
                  }
                : s
            )
          : [];
      }
    } catch (err) {
      console.error("Failed to load NetVOLT store:", err);
    }
  }

  public save() {
    try {
      if (!fs.existsSync(DATA_DIR)) {
        fs.mkdirSync(DATA_DIR, { recursive: true });
      }
      const payload: PersistedState = {
        subnets: this.subnets,
        devices: Array.from(this.devices.values()),
        scans: this.scans.slice(0, 50),
      };
      fs.writeFileSync(STORE_PATH, JSON.stringify(payload, null, 2), "utf8");
    } catch (err) {
      console.error("Failed to save NetVOLT store:", err);
    }
  }
}

export const store = new NetvoltStore();
