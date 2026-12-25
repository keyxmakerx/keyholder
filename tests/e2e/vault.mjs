// A vault for the tests that lend nothing from one. Keyholder approves nothing before it has compared its database with
// the note that it keeps in the vault, so each test's database needs a vault of its own that is there and unsealed.
import net from "node:net";

const MARKS = "/v1/kv/metadata/kh/mark/";

// A vault that only keeps the notes, takes values without keeping them, and hangs up on everything else. node:http refuses the method LIST, so this reads
// the requests itself.
export async function notesOnly() {
  const names = new Set();
  const answer = (method, path) => {
    if (method === "LIST" && path === MARKS) {
      return names.size ? [200, { data: { keys: [...names] } }] : [404, { errors: [] }];
    }
    const name = path.split("/").pop();
    if (method === "POST" && path === `/v1/kv/data/kh/mark/${name}`) {
      names.add(name);
      return [200, { data: {} }];
    }
    if (method === "DELETE" && path === `${MARKS}${name}`) {
      names.delete(name);
      return [204];
    }
    // The value of a new key. It is taken and forgotten: nothing reads it here.
    if (method === "POST" && /^\/v1\/kv\/data\/kh\/k_\w+$/.test(path)) return [200, { data: { version: 1 } }];
    return null;
  };
  const server = net.createServer((socket) => {
    let got = "";
    socket.on("error", () => {});
    socket.on("data", (chunk) => {
      got += chunk.toString("latin1");
      const end = got.indexOf("\r\n\r\n");
      if (end < 0) return;
      const length = Number(/^content-length: *(\d+)/im.exec(got.slice(0, end))?.[1] ?? 0);
      if (got.length < end + 4 + length) return;
      const [method, path] = got.split(" ");
      const a = answer(method, path);
      if (!a) return socket.destroy();
      const body = a[1] ? JSON.stringify(a[1]) : "";
      socket.end(`HTTP/1.1 ${a[0]} x\r\ncontent-type: application/json\r\ncontent-length: ${body.length}\r\nconnection: close\r\n\r\n${body}`);
    });
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  return { addr: `http://127.0.0.1:${server.address().port}`, close: () => server.close() };
}
