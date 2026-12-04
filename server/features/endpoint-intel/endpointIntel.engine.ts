import { AssetsRepo } from "../assets/assets.repo.js";
import { AuditRepo } from "../assets/audit.repo.js";
import { NetworkRepo } from "../topology/network.repo.js";
import { PatchSimulationRuleInput } from "../../core/types/domain.js";
import { buildAppDependencyMap } from "./analyzers/dependencyMap.analyzer.js";
import { getGhostSoftwareReport } from "./analyzers/ghostSoftware.analyzer.js";
import { analyzeGoldenTwins } from "./analyzers/goldenTwin.analyzer.js";
import { simulatePatchCompatibility } from "./analyzers/patchSimulator.analyzer.js";

export { compareVersionStrings } from "./analyzers/shared.js";

export class EndpointIntelEngine {
  constructor(
    private assetsRepo: AssetsRepo,
    private networkRepo: NetworkRepo,
    private auditRepo: AuditRepo
  ) {}

  analyzeGoldenTwins() {
    return analyzeGoldenTwins(this.assetsRepo, this.auditRepo);
  }

  buildAppDependencyMap() {
    return buildAppDependencyMap(this.assetsRepo, this.networkRepo, this.auditRepo);
  }

  simulatePatchCompatibility(input: PatchSimulationRuleInput) {
    return simulatePatchCompatibility(
      this.assetsRepo,
      this.networkRepo,
      this.auditRepo,
      input
    );
  }

  getGhostSoftwareReport() {
    return getGhostSoftwareReport(this.assetsRepo, this.auditRepo);
  }
}
