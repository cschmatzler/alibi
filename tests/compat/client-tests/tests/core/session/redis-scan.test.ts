import { once } from "node:events";
import { createServer, type Socket } from "node:net";

import { expect } from "vitest";

import { assertExactJsonModel } from "../../../support/assurance/exact-json";
import { compatScenario } from "../../../support/scenario";

function readCommand(buffer: Buffer): { consumed: number; args: string[] } | undefined {
  let end = buffer.indexOf("\r\n");
  if (end < 0) return;
  const count = Number(buffer.toString("utf8", 1, end));
  if (buffer[0] !== 42 || !Number.isSafeInteger(count) || count < 1) {
    throw new Error("Expected a Redis array command");
  }
  let offset = end + 2;
  const args = [];
  for (let index = 0; index < count; index += 1) {
    end = buffer.indexOf("\r\n", offset);
    if (end < 0) return;
    const length = Number(buffer.toString("utf8", offset + 1, end));
    if (buffer[offset] !== 36 || !Number.isSafeInteger(length) || length < 0) {
      throw new Error("Expected a Redis string argument");
    }
    const start = end + 2;
    if (buffer.length < start + length + 2) return;
    args.push(buffer.toString("utf8", start, start + length));
    offset = start + length + 2;
  }
  return { consumed: offset, args };
}

function scanResult(cursor: string, keys: string[]) {
  const bulk = (text: string) => `$${Buffer.byteLength(text)}\r\n${text}\r\n`;
  return `*2\r\n${bulk(cursor)}*${keys.length}\r\n${keys.map(bulk).join("")}`;
}

async function observeScan(
  operation: "list" | "clear",
  request: (port: number) => Promise<Response>,
) {
  const sockets = new Set<Socket>();
  const commands: string[][] = [];
  const remaining = new Set(["scan-proof:first", "scan-proof:second", "scan-proof:third"]);
  const server = createServer((socket) => {
    sockets.add(socket);
    socket.once("close", () => sockets.delete(socket));
    socket.on("error", () => {});
    let received: Buffer = Buffer.alloc(0);
    socket.on("data", (chunk: Buffer) => {
      try {
        received = Buffer.concat([received, chunk]);
        for (let command = readCommand(received); command; command = readCommand(received)) {
          received = received.subarray(command.consumed);
          const [name, ...args] = command.args;
          if (name?.toUpperCase() === "CLIENT") {
            socket.write("+OK\r\n");
            continue;
          }
          commands.push([name!.toUpperCase(), ...args]);
          if (name?.toUpperCase() === "SCAN" && args[0] === "0") {
            socket.write(
              scanResult(
                "7",
                operation === "list"
                  ? ["scan-proof:first", "scan-proof:second"]
                  : ["scan-proof:first"],
              ),
            );
          } else if (name?.toUpperCase() === "SCAN" && args[0] === "7") {
            socket.write(
              scanResult(
                "0",
                operation === "list"
                  ? ["scan-proof:second", "scan-proof:third"]
                  : ["scan-proof:second"],
              ),
            );
          } else if (name?.toUpperCase() === "DEL" && args[0] === "scan-proof:first") {
            const deleted = remaining.delete(args[0]);
            socket.write(deleted ? ":1\r\n" : ":0\r\n");
          } else if (name?.toUpperCase() === "DEL" && args[0] === "scan-proof:second") {
            socket.write("-READONLY Redis fixture rejects the second deletion\r\n");
          } else {
            socket.write("-ERR Unexpected Redis command in scan fixture\r\n");
          }
        }
      } catch {
        socket.destroy();
      }
    });
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  try {
    const address = server.address();
    if (!address || typeof address === "string") throw new Error("Missing Redis fixture port");
    const body = await assertExactJsonModel(
      operation === "list" ? { keys: ["first", "second", "third"] } : { readOnly: true },
      async () => {
        const response = await request(address.port);
        expect(response.status).toBe(200);
        expect(response.headers.get("content-type")?.split(";")[0]).toBe("application/json");
        return response;
      },
    );
    return { body, commands, remaining: [...remaining] };
  } finally {
    for (const socket of sockets) socket.destroy();
    const closed = once(server, "close");
    server.close();
    await closed;
  }
}

compatScenario(
  "Redis scan deduplicates pages and retains completed deletions after failure",
  async (ctx) => {
    const actor = ctx.actor();
    const scan = (operation: "list" | "clear") =>
      observeScan(operation, (port) =>
        actor.fetch(`${ctx.baseURL}/api/auth/__test/redis-storage/scan?operation=${operation}`, {
          headers: { "x-compat-redis-port": String(port) },
        }),
      );
    const list = await scan("list");
    expect(list).toEqual({
      body: { keys: ["first", "second", "third"] },
      commands: [
        ["SCAN", "0", "MATCH", "scan-proof:*", "COUNT", "100"],
        ["SCAN", "7", "MATCH", "scan-proof:*", "COUNT", "100"],
      ],
      remaining: ["scan-proof:first", "scan-proof:second", "scan-proof:third"],
    });
    const clear = await scan("clear");
    expect(clear).toEqual({
      body: { readOnly: true },
      commands: [
        ["SCAN", "0", "MATCH", "scan-proof:*", "COUNT", "100"],
        ["DEL", "scan-proof:first"],
        ["SCAN", "7", "MATCH", "scan-proof:*", "COUNT", "100"],
        ["DEL", "scan-proof:second"],
      ],
      remaining: ["scan-proof:second", "scan-proof:third"],
    });
    return { list, clear };
  },
);
