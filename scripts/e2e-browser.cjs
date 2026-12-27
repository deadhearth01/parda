// The browser half of e2e-browser.sh.
const fs = require("fs");
const { chromium } = require("playwright");

const VALUES = ["Meenakshi Raghunathan", "meenakshi.r@example.org", "+91 98765 43210"];
const PIECES = /meenakshi|raghunathan|98765|43210/i;
const isApi = (h) =>
  /^(api|router|integrate|models|codestral|ai-gateway|dashscope)[.-]|githubcopilot|openrouter|openai\.azure|googleapis\.com$/.test(h);

// What each site's own page sends; the others post JSON.
const SPECIAL = {
  "chatgpt.com": ["/backend-api/conversation", (t) => ({ action: "next", model: "auto",
    messages: [{ id: "1", author: { role: "user" }, content: { content_type: "text", parts: [t] } }] })],
  "chat.openai.com": ["/backend-api/conversation", (t) => ({ action: "next",
    messages: [{ author: { role: "user" }, content: { content_type: "text", parts: [t] } }] })],
  "claude.ai": ["/api/organizations/o/chat_conversations/c/completion", (t) => ({ prompt: t, timezone: "Asia/Kolkata" })],
  "gemini.google.com": ["/_/BardChatUi/data/assistant.lamda.BardFrontendService/StreamGenerate",
    (t) => new URLSearchParams({ "f.req": JSON.stringify([null, JSON.stringify([[t, 0, null], ["en"]])]), at: "tok" }).toString()],
  "meta.ai": ["/api/graphql/", (t) => new URLSearchParams({ lsd: "x", variables: JSON.stringify({ message: { sensitive_string_value: t } }) }).toString()],
};

async function chat(page, kind, path, body) {
  return page.evaluate(async ([kind, path, body]) => {
    const show = document.getElementById("a");
    show.textContent = "";
    const event = (j) => { if (j.text) show.textContent += j.text; return j.type === "done"; };
    if (kind === "ws") {
      await new Promise((ok, no) => {
        const ws = new WebSocket(`wss://${location.host}${path}`);
        ws.onopen = () => ws.send(body);
        ws.onmessage = (m) => { if (event(JSON.parse(m.data))) { ws.close(); ok(); } };
        ws.onerror = () => no(new Error("the socket failed"));
        setTimeout(() => no(new Error("the socket says nothing")), 8000);
      });
    } else {
      const form = !body.startsWith("{");
      const r = await fetch(path, { method: "POST", body,
        headers: { "content-type": form ? "application/x-www-form-urlencoded" : "application/json", accept: "text/event-stream" } });
      if (!r.ok) throw new Error(`${r.status} ${(await r.text()).slice(0, 200)}`);
      const rd = r.body.pipeThrough(new TextDecoderStream()).getReader();
      let buf = "";
      for (;;) {
        const { value, done } = await rd.read();
        if (done) break;
        buf += value;
        let i;
        while ((i = buf.indexOf("\n\n")) >= 0) {
          const line = buf.slice(0, i).split("\n").find((l) => l.startsWith("data: "));
          buf = buf.slice(i + 2);
          if (line) event(JSON.parse(line.slice(6)));
        }
      }
    }
    return show.textContent;
  }, [kind, path, body]);
}

(async () => {
  const browser = await chromium.launch({ channel: "chromium", args: [`--proxy-pac-url=${process.env.PAC}`] });
  const sites = JSON.parse(fs.readFileSync(process.env.HOSTS)).filter((h) => !isApi(h));
  const context = await browser.newContext();
  let failed = 0, passed = 0;
  const fail = (what, why) => { failed++; console.log(`FAIL  ${what}: ${String(why).split("\n")[0].slice(0, 300)}`); };
  const one = async (host) => {
    const page = await context.newPage();
    try {
      await page.goto(`https://${host}/`, { timeout: 10000 });
      const [path, make] = SPECIAL[host] || ["/api/chat", (t) => ({ model: "m", messages: [{ role: "user", content: t }] })];
      for (const kind of ["fetch", "ws"]) {
        const text = `ticket ${kind} ${host}: ask ${VALUES.join(", ")} about the visit`;
        const made = kind === "ws" ? { type: "send", text } : make(text);
        const shown = await chat(page, kind, kind === "ws" ? "/ws/chat" : path, typeof made === "string" ? made : JSON.stringify(made));
        const missing = VALUES.filter((v) => !shown.includes(v));
        const asked = new RegExp(`${kind}[ +]${host.replaceAll(".", "\\.")}`);
        // These three restore answers on the addresses parda knows only, and
        // no WebSocket is among them: the tags stay, which is safe.
        const tagged = kind === "ws" && ["chatgpt.com", "chat.openai.com", "claude.ai", "gemini.google.com"].includes(host);
        if (tagged ? !shown.includes("[EMAIL_") : missing.length) fail(`${host} ${kind}`, `the page lacks ${missing.join(" and ")}: ${shown}`);
        else if (!asked.test(fs.readFileSync(process.env.SEEN, "utf8"))) fail(`${host} ${kind}`, "the site was never asked");
        else passed++;
      }
    } catch (e) { fail(host, e.message || e); }
    await page.close();
  };
  const queue = [...sites];
  await Promise.all(Array.from({ length: 6 }, async () => { while (queue.length) await one(queue.shift()); }));
  await browser.close();
  const leaks = fs.readFileSync(process.env.SEEN, "utf8").split("\n").filter((l) => PIECES.test(l));
  for (const l of leaks.slice(0, 5)) fail("LEAKED", l);
  console.log(`${sites.length} sites, ${passed} chats passed, ${failed} failed; ${leaks.length} requests with personal data reached a site`);
  process.exit(failed ? 1 : 0);
})();
