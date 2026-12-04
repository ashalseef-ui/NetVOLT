import dotenv from "dotenv";
import { createNetVoltApp } from "./server/app.js";
import { loadRuntimeConfig } from "./server/core/config/runtime.js";

dotenv.config();

async function bootstrap() {
  const config = loadRuntimeConfig();

  if (config.nodeMajor < 18) {
    console.error(
      `[NetVOLT] Node.js ${config.nodeVersion} is unsupported. Please install Node.js 20 LTS or 22 LTS.`
    );
    process.exit(1);
  }

  const { app, db, scheduler } = await createNetVoltApp(config);
  scheduler.start();

  app.listen(config.port, config.bindHost, () => {
    console.log(
      `NetVOLT listening on http://${config.bindHost}:${config.port} (SQLite: ${db.engine} @ ${config.dbPath})`
    );
  });
}

bootstrap().catch((err) => {
  console.error("[NetVOLT] Fatal startup error:", err);
  process.exit(1);
});
