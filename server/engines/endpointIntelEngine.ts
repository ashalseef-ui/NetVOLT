import { AssetsRepo } from "../db/repositories/assetsRepo.js";
import { AuditRepo } from "../db/repositories/auditRepo.js";
import { NetworkRepo } from "../db/repositories/networkRepo.js";
import { PatchSimulationRuleInput } from "../types/domain.js";
import { buildAppDependencyMap } from "./endpointIntel/dependencyMapAnalyzer.js";
import { getGhostSoftwareReport } from "./endpointIntel/ghostSoftwareAnalyzer.js";
import { analyzeGoldenTwins } from "./endpointIntel/goldenTwinAnalyzer.js";
import { simulatePatchCompatibility } from "./endpointIntel/patchSimulator.js";

export { compareVersionStrings } from "./endpointIntel/shared.js";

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
