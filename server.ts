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

  const server = app.listen(config.port, config.bindHost, () => {
    console.log(
      `NetVOLT listening on http://${config.bindHost}:${config.port} (SQLite: ${db.engine} @ ${config.dbPath})`
    );
  });

  server.on("error", (err: NodeJS.ErrnoException) => {
    if (err.code === "EADDRINUSE") {
      console.error(
        `[NetVOLT] Port ${config.port} on ${config.bindHost} is already in use. Close the other NetVOLT window or set PORT to a free port.`
      );
    } else {
      console.error("[NetVOLT] Server failed to start:", err);
    }
    try {
      scheduler.stop();
      db.close();
    } catch {
      // ignore
    }
    process.exit(1);
  });

  let shuttingDown = false;
  const shutdown = () => {
    if (shuttingDown) return;
    shuttingDown = true;
    scheduler.stop();
    server.close(() => {
      try {
        db.close();
      } catch {
        // ignore close errors
      }
      process.exit(0);
    });
    setTimeout(() => {
      try {
        db.close();
      } catch {
        // ignore
      }
      process.exit(0);
    }, 3000).unref();
  };

  process.on("SIGINT", shutdown);
  process.on("SIGTERM", shutdown);
}

bootstrap().catch((err) => {
  console.error("[NetVOLT] Fatal startup error:", err);
  process.exit(1);
});
