import { DiscoveryRepo } from "./discovery.repo.js";
import { ScanCoordinator } from "./scan.coordinator.js";

export class SchedulerService {
  private timer: NodeJS.Timeout | null = null;
  private activeSchedules = new Set<string>();

  constructor(
    private discoveryRepo: DiscoveryRepo,
    private scanCoordinator: ScanCoordinator
  ) {}

  start() {
    if (this.timer) return;
    this.timer = setInterval(() => {
      void this.tick();
    }, 30000);
  }

  stop() {
    if (this.timer) {
      clearInterval(this.timer);
      this.timer = null;
    }
  }

  async tick() {
    const now = Date.now();
    const schedules = this.discoveryRepo.listSchedules();
    for (const sch of schedules) {
      if (!sch.enabled) continue;
      if (this.activeSchedules.has(sch.id)) continue;
      const nextMs = Date.parse(sch.next_run_at);
      if (Number.isFinite(nextMs) && nextMs <= now) {
        this.activeSchedules.add(sch.id);
        try {
          if (
            this.scanCoordinator.hasEquivalentScan({
              targets: sch.targets,
              methods: sch.methods,
              ports: sch.ports,
              credential_profile_id: sch.credential_profile_id,
            })
          ) {
            this.discoveryRepo.markScheduleExecuted(sch.id, sch.interval_minutes);
            continue;
          }
          this.discoveryRepo.markScheduleExecuted(sch.id, sch.interval_minutes);
          await this.scanCoordinator.startScan({
            targets: sch.targets,
            methods: sch.methods,
            ports: sch.ports,
            credential_profile_id: sch.credential_profile_id,
            confirm_large_scan: true,
          });
        } catch {
          // Keep scheduler resilient if a schedule target fails validation
        } finally {
          this.activeSchedules.delete(sch.id);
        }
      }
    }
  }
}
