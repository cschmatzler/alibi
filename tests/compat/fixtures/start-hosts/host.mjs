import { createServer } from "vite";

const host = await createServer({ server: { host: "127.0.0.1", port: 0 } });
await host.listen();
process.send(host.httpServer.address().port);
