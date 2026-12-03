import http from "node:http";

const PORT = Number(process.env.PORT || 3000);

function makeDummyJWT(payload) {
  const header = Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" })).toString("base64url");
  const body = Buffer.from(JSON.stringify(payload)).toString("base64url");
  const sig = Buffer.from("testbed-dummy-signature-0000").toString("base64url");
  return `${header}.${body}.${sig}`;
}

const dummyServiceJWT = makeDummyJWT({ role: "service_role", iss: "supabase-testbed" });
const dummyBundleJS = `
// Simulated vibe-coded production frontend bundle (for local security testbed only)
const openaiKey = "sk-proj-TestBedFakeKeyOnly1234567890AbCdEfGhIj";
const supabaseServiceKey = "${dummyServiceJWT}";
const clientSecretToken = "q8W3eR7tY2uI9oP4aS6dF1gH5jK0lZ8xC";

export async function sendPrompt(prompt) {
  return fetch("/api/chat", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ prompt }),
  });
}
`;

const server = http.createServer((req, res) => {
  const urlPath = (req.url || "/").split("?")[0];

  if (urlPath === "/") {
    res.writeHead(200, {
      "Content-Type": "text/html; charset=utf-8",
      "Access-Control-Allow-Origin": "*",
      "Set-Cookie": "vibe_session=demo123; Path=/",
    });
    res.end(`<!doctype html>
<html lang="en">
  <head><title>Vibe App Testbed</title></head>
  <body>
    <h1>My Vibe App (Local Vulnerable Testbed)</h1>
    <script src="/_next/static/chunks/main-84a9f.js"></script>
  </body>
</html>`);
    return;
  }

  if (urlPath === "/_next/static/chunks/main-84a9f.js") {
    res.writeHead(200, { "Content-Type": "application/javascript; charset=utf-8" });
    res.end(dummyBundleJS);
    return;
  }

  if (urlPath === "/_next/static/chunks/main-84a9f.js.map") {
    res.writeHead(200, { "Content-Type": "application/json; charset=utf-8" });
    res.end(JSON.stringify({
      version: 3,
      file: "main-84a9f.js",
      sources: ["src/app/page.tsx", "src/lib/ai.ts"],
      mappings: "AAAA,OAAO,CAAC,GAAG",
    }));
    return;
  }

  if (urlPath === "/api/chat") {
    res.writeHead(405, {
      "Content-Type": "application/json",
      "Access-Control-Allow-Origin": "*",
    });
    res.end(JSON.stringify({ error: "Method Not Allowed" }));
    return;
  }

  if (urlPath === "/robots.txt") {
    res.writeHead(200, { "Content-Type": "text/plain; charset=utf-8" });
    res.end("User-agent: *\nDisallow: /admin-internal\n");
    return;
  }

  // Custom 404 SPA fallback returning HTTP 200 OK to validate Baseline 404 anti-false-positive logic.
  res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
  res.end(`<!doctype html><html><body><h1>404 - Page Not Found: ${urlPath}</h1></body></html>`);
});

server.listen(PORT, "127.0.0.1", () => {
  console.log(`TelYourLeaks vulnerable testbed listening at http://127.0.0.1:${PORT}`);
});
