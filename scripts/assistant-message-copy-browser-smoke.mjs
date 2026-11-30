#!/usr/bin/env node
// Copy in the Assistant reaches the device clipboard through Home.
// The real Assistant capsule runs opaque-sandboxed inside an opaque Home GUI
// frame, as installed; the top document runs the real Home Clipboard host and
// prompt. Copy on a sent message writes the typed text, Copy on a reply writes
// its Markdown source (while it streams, the source received so far; once a
// stream ends without a confirmed outcome, the partial reply kept), Copy on a
// code block writes the code, and Copy in the pasted-text editor writes the
// pasted text. A cancelled or oversized copy says so instead of doing nothing,
// and under a Home page from before the update (its Clipboard does not know
// the message purpose yet) Copy says to reload Home.
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { once } from "node:events";
import { readFile, mkdir } from "node:fs/promises";
import { extname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { chromium } from "./system-uiux-fixture.mjs";
import { productSmokeLaunchOptions } from "./product-smoke-browser.mjs";

const root = resolve(fileURLToPath(new URL("../", import.meta.url)));
const schema = "elastos.assistant.workspace/v2";
const homeToken = "assistant-copy-fixture";
const textOffer = { id: "offer:text-fixture", title: "Text fixture", operation: "text.generate",
  input_modalities: ["text/plain"], output_modalities: ["text/plain"] };
const typed = "Why is the sky blue?  Keep <it> short & exact.";
const reply = [
  "**Rayleigh scattering**: shorter wavelengths scatter more.",
  "",
  "```js",
  "const answer = 42;",
  "```",
  "",
  "- blue scatters ~5.5× more than red",
].join("\n");
const oversized = "x".repeat(65_537);
const streamed = ["**Streaming** reply, ", "first part."];
const pasted = `Pasted notes ${"π and ✓ ".repeat(1500)}END`;

const workspace = (session) => ({
  v: 1, activeSessionId: session.id, sessionMode: "chat", liveOfferId: textOffer.id, selectedModelCid: null,
  composerDraft: { text: "", parts: [] }, projects: [], usageTurns: [],
  sessions: [{ title: "Copy room", mode: "chat", composerDraft: { text: "", parts: [] }, ...session }],
});
const savedRoom = workspace({
  id: "copy-room",
  messages: [
    { role: "user", text: typed, modelText: typed },
    { role: "agent", text: reply },
    { role: "user", text: "And a long one?", modelText: "And a long one?" },
    { role: "agent", text: oversized },
  ],
});
// A turn still running when the room opens: the Assistant resumes it and
// streams the reply from the run's events.
const streamingRoom = workspace({
  id: "stream-room",
  messages: [{ role: "user", text: "Stream me something", modelText: "Stream me something" }],
  lastTurn: { turnId: "turn-stream", providerRunId: "run-stream", createRequestId: "request-stream",
    state: "streaming", startedAt: Date.now() - 1000 },
});

// `run` is open (text so far, no outcome) or unknown (the run ends with its
// outcome unknown, so the Assistant keeps the partial reply).
const fixture = { stored: null, run: "open" };
const errors = [];
const server = createServer(async (req, res) => {
  const url = new URL(req.url, "http://fixture");
  const origin = `http://127.0.0.1:${server.address().port}`;
  const headers = {
    "access-control-allow-origin": "null",
    "access-control-allow-headers": "content-type,x-elastos-home-token",
    "access-control-allow-methods": "GET,POST,PUT,OPTIONS",
    "cache-control": "no-store",
  };
  const send = (status, type, body) => { res.writeHead(status, { ...headers, "content-type": type }); res.end(body); };
  const json = (value, status = 200) => send(status, "application/json", JSON.stringify(value));
  try {
    if (req.method === "OPTIONS") { res.writeHead(204, headers); res.end(); return; }
    if (url.pathname === "/") {
      // Home: the trusted top document, its Clipboard prompt and host. App
      // frames bind on their first exact home:app-ready, as in Home.
      // ?home=before-update loads Home's Clipboard as it was before Assistant
      // copied messages: a Home page not reloaded since the update.
      const homeAssets = url.searchParams.get("home") === "before-update" ? "/apps/home-before-update" : "/apps/home";
      send(200, "text/html", `<!doctype html><style>html,body,iframe{width:100%;height:100%;margin:0;border:0}</style>
        <iframe id="gui" title="Home GUI" sandbox="allow-downloads allow-forms allow-modals allow-pointer-lock allow-scripts"
          src="/gui?home_origin=${encodeURIComponent(origin)}"></iframe>
        <section id="home-clipboard-prompt" role="dialog" aria-modal="true" aria-hidden="true" hidden
          style="position:fixed;inset:auto 0 0 0;background:#fff;padding:16px">
          <h1 id="home-clipboard-title">Clipboard request</h1><p id="home-clipboard-copy"></p>
          <button id="home-clipboard-allow" type="button">Continue</button>
          <button id="home-clipboard-cancel" type="button">Cancel</button>
        </section>
        <script type="module">
          import { createHomeClipboardFrameState, createHomeClipboardHost, createHomeClipboardPrompt } from "${homeAssets}/home-clipboard-host.js";
          const written = [], writes = [];
          const prompt = createHomeClipboardPrompt({
            root: document.querySelector("#home-clipboard-prompt"),
            title: document.querySelector("#home-clipboard-title"),
            copy: document.querySelector("#home-clipboard-copy"),
            allowButton: document.querySelector("#home-clipboard-allow"),
            cancelButton: document.querySelector("#home-clipboard-cancel"),
          });
          const host = createHomeClipboardHost({
            clipboard: { readText: () => navigator.clipboard.readText(),
              async writeText(text) {
                written.push(text);
                const write = { started: performance.now(), state: "pending" };
                writes.push(write);
                try { await navigator.clipboard.writeText(text); write.state = "fulfilled"; }
                catch (error) { write.state = "rejected"; write.error = String(error); throw error; }
                finally { write.finished = performance.now(); }
              } },
            prompt,
          });
          const app = { targetId: "assistant", homeToken: ${JSON.stringify(homeToken)}, origin: "null",
            parentOrigin: location.origin, source: null, clipboardState: createHomeClipboardFrameState() };
          window.__home = { written, writes, allowClicks: 0 };
          // Counts the Continue clicks the top document received, so a prompt
          // left open after the driver's click says whether the click landed.
          document.querySelector("#home-clipboard-allow").addEventListener("click", () => { window.__home.allowClicks += 1; }, true);
          addEventListener("message", event => {
            const data = event.data;
            if (!data || typeof data !== "object" || data.homeToken !== app.homeToken || event.origin !== app.origin) return;
            const ready = data.type === "home:app-ready" && Object.keys(data).sort().join() === "homeToken,type";
            if (!app.source) { if (!ready) return; app.source = event.source; }
            if (app.source !== event.source) return;
            const context = { kind: "app-frame", ...app };
            if (ready) { host.resetFrame(app.clipboardState, context); return; }
            host.handle(event, context, data);
          });
        </script>`);
      return;
    }
    if (url.pathname === "/gui") {
      // Home GUI: hosts the Assistant frame and raises its room once ready.
      const homeOrigin = url.searchParams.get("home_origin");
      send(200, "text/html", `<!doctype html><style>html,body,iframe{width:100%;height:100%;margin:0;border:0}</style>
        <iframe title="Assistant" sandbox="allow-downloads allow-forms allow-modals allow-pointer-lock allow-scripts" allow="autoplay; fullscreen *"
          src="/apps/assistant/?home_origin=${encodeURIComponent(homeOrigin)}#home_token=${homeToken}"></iframe>
        <script>addEventListener('message',event=>{if(event.data?.type==='home-agent:ready'){
          event.source.postMessage({type:'home-agent:open'},'*');
          event.source.postMessage({type:'home-agent:shelf-handover',on:true},'*');}});</script>`);
      return;
    }
    if (url.pathname.startsWith("/api/")) {
      assert.equal(req.headers["x-elastos-home-token"], homeToken);
      const chunks = []; for await (const chunk of req) chunks.push(chunk);
      const body = Buffer.concat(chunks).toString("utf8");
      const input = body ? JSON.parse(body) : null;
      if (url.pathname === "/api/apps/assistant/workspace-v2") {
        if (req.method === "GET") { json(fixture.stored); return; }
        assert.equal(req.method, "PUT");
        if (input.if_revision !== fixture.stored.revision) { json({ error: "workspace revision conflict" }, 409); return; }
        fixture.stored = { schema, revision: fixture.stored.revision + 1, document: input.document };
        json(fixture.stored); return;
      }
      if (url.pathname === "/api/provider/model/offers_list") { json({ offers: [textOffer] }); return; }
      if (url.pathname === "/api/capsules/catalog") {
        json({ schema: "elastos.capsules.catalog/v1", model_catalog_state: "verified", capsules: [] }); return;
      }
      if (url.pathname === "/api/provider/model/runs_get") { json({ run_id: input.run_id }); return; }
      if (url.pathname === "/api/provider/model/runs_events") {
        assert.equal(input.run_id, "run-stream");
        const after = Number(input.after_sequence) || 0;
        const events = [
          { sequence: 1, kind: "text_delta", data: { text: streamed[0] } },
          { sequence: 2, kind: "text_delta", data: { text: streamed[1] } },
          ...(fixture.run === "unknown" ? [{ sequence: 3, kind: "settlement_unknown", data: {} }] : []),
        ].filter(event => event.sequence > after);
        json({ events, next_cursor: Math.max(after, ...events.map(event => event.sequence)), has_more: false });
        return;
      }
      throw new Error(`Unexpected API operation: ${req.method} ${url.pathname}`);
    }
    if (url.pathname === "/favicon.ico") { res.writeHead(204); res.end(); return; }
    const match = url.pathname.match(/^\/apps\/(assistant|home|home-before-update)\/(.*)$/);
    assert.ok(match, `Unexpected asset: ${url.pathname}`);
    const base = resolve(root, "capsules", match[1] === "assistant" ? "assistant" : "home", "browser");
    const path = resolve(base, match[2] || "index.html");
    assert.ok(path.startsWith(`${base}/`));
    let content = await readFile(path);
    if (match[1] === "home-before-update" && match[2] === "home-clipboard-protocol.js") {
      const current = content.toString("utf8");
      const before = current.replace(/\n {4}"message\.text": Object\.freeze\(\{[^}]*\}\),/, "");
      assert.notEqual(before, current, "the fixture removes the message purpose from Home's Clipboard");
      content = before;
    }
    send(200, ({ ".html": "text/html", ".js": "text/javascript", ".mjs": "text/javascript", ".css": "text/css",
      ".svg": "image/svg+xml", ".woff2": "font/woff2" })[extname(path)] || "application/octet-stream", content);
  } catch (error) { errors.push(String(error)); json({ error: "fixture failure" }, 500); }
});

let browser, page, stage = "launch";
const pageErrors = [];
try {
  server.listen(0, "127.0.0.1"); await once(server, "listening");
  const origin = `http://127.0.0.1:${server.address().port}`;
  browser = await chromium.launch({ headless: true, ...productSmokeLaunchOptions() });
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 } });
  await context.grantPermissions(["clipboard-read", "clipboard-write"], { origin });
  const open = async (document, query = "") => {
    fixture.stored = { schema, revision: 1, document: structuredClone(document) };
    await page?.close();
    page = await context.newPage();
    page.on("pageerror", error => pageErrors.push(`${stage}: ${error}`));
    await page.goto(`${origin}/${query}`);
    return page.frameLocator("#gui").frameLocator("iframe");
  };
  const clipboard = () => page.evaluate(() => navigator.clipboard.readText());
  const resetClipboard = text => page.evaluate(value => navigator.clipboard.writeText(value), text);
  const promptRoot = () => page.locator("#home-clipboard-prompt");
  const status = button => button.locator("xpath=following-sibling::*[contains(@class,'agent-copy-status')]");

  async function copyThroughHome(button, expected, label, hover = null) {
    stage = label;
    // A previous copy's feedback cannot satisfy this attempt's observation.
    await status(button).waitFor({ state: "detached", timeout: 10000 });
    await resetClipboard("clipboard before copy");
    await hover?.hover();
    // Observe before the actual click so feedback survives its 2.4 s lifetime
    // in diagnostics, including when the driver holds a click's return.
    const observation = await button.evaluateHandle(node => {
      const timeline = [];
      let clickedAt, previous, frame;
      const record = () => {
        if (clickedAt === undefined) return;
        const state = {
          statusText: node.nextElementSibling?.matches(".agent-copy-status") ? node.nextElementSibling.textContent : null,
          "data-copy-pending": node.getAttribute("data-copy-pending"),
          button: { connected: node.isConnected, disabled: node.disabled,
            ariaDisabled: node.getAttribute("aria-disabled"), copied: node.getAttribute("data-copied"),
            visible: node.checkVisibility({ checkOpacity: true, checkVisibilityCSS: true }) },
        };
        const current = JSON.stringify(state);
        if (current === previous) return;
        previous = current;
        timeline.push({ atMs: Math.round((performance.now() - clickedAt) * 10) / 10, ...state });
      };
      const sample = () => { record(); frame = requestAnimationFrame(sample); };
      const start = () => { clickedAt = performance.now(); sample(); };
      node.addEventListener("click", start, { capture: true, once: true });
      const observer = new MutationObserver(record);
      observer.observe(node.ownerDocument.documentElement, {
        childList: true, subtree: true, attributes: true, characterData: true,
      });
      return { timeline, stop() {
        record(); observer.disconnect(); cancelAnimationFrame(frame);
        node.removeEventListener("click", start, true);
      } };
    });
    try {
      await button.click();
      await promptRoot().waitFor({ state: "visible", timeout: 3000 }).catch(async () => {
        const said = await status(button).textContent({ timeout: 500 }).catch(() => "");
        throw new Error(`${label}: Copy did not ask Home to write the clipboard${said ? ` (it said "${said}")` : ""}`);
      });
      await page.locator("#home-clipboard-allow").click();
      // Continue settles the request and closes the prompt synchronously
      // (home-clipboard-host.js settle). A prompt still open here is a failure
      // of the confirmation step, not of the later Copied label.
      await promptRoot().waitFor({ state: "hidden", timeout: 3000 }).catch(async () => {
        const clicks = await page.evaluate(() => window.__home.allowClicks).catch(() => "unknown");
        throw new Error(`${label}: Home prompt stayed open after Continue (Continue clicks received: ${clicks})`);
      });
      const feedback = status(button).filter({ hasText: /^Copied$/ });
      await feedback.waitFor({ state: "visible", timeout: 10000 });
      // The clicked button must keep visible feedback for a person to read,
      // measured after the confirmation click returns.
      await feedback.evaluate(node => new Promise((resolve, reject) => {
        let frame, timer;
        const visible = () => node.isConnected && node.textContent === "Copied" &&
          node.checkVisibility({ checkOpacity: true, checkVisibilityCSS: true });
        const finish = error => {
          clearTimeout(timer); cancelAnimationFrame(frame); observer.disconnect();
          if (error) reject(error); else resolve();
        };
        const check = () => {
          if (!visible()) { finish(new Error("Copied disappeared before 300 ms")); return; }
          frame = requestAnimationFrame(check);
        };
        const observer = new MutationObserver(() => {
          if (!visible()) finish(new Error("Copied disappeared before 300 ms"));
        });
        observer.observe(node.ownerDocument.documentElement, {
          childList: true, subtree: true, attributes: true, characterData: true,
        });
        timer = setTimeout(() => finish(visible() ? null : new Error("Copied disappeared before 300 ms")), 300);
        check();
      }), undefined, { timeout: 10000 });
    } catch (error) {
      const buttonState = await button.evaluate(node => ({
        statusText: node.nextElementSibling?.matches(".agent-copy-status") ? node.nextElementSibling.textContent : null,
        "data-copy-pending": node.getAttribute("data-copy-pending"),
        button: { connected: node.isConnected, disabled: node.disabled,
          ariaDisabled: node.getAttribute("aria-disabled"), copied: node.getAttribute("data-copied"),
          visible: node.getClientRects().length > 0 },
      }), undefined, { timeout: 1000 }).catch(error => ({ buttonError: String(error) }));
      const home = await page.evaluate(() => ({ ...window.__home,
        prompt: { hidden: document.querySelector("#home-clipboard-prompt").hidden,
          text: document.querySelector("#home-clipboard-copy").textContent },
      }));
      const timeline = await observation.evaluate(trace => trace.timeline);
      throw new Error(`${label}: Copy feedback failed: ${JSON.stringify({ ...buttonState, ...home, timeline })}`, { cause: error });
    } finally {
      await observation.evaluate(trace => trace.stop());
      await observation.dispose();
    }
    assert.equal(await clipboard(), expected, `${label}: the clipboard holds the exact text`);
  }

  stage = "saved conversation";
  let frame = await open(savedRoom);
  for (const viewport of [{ width: 1280, height: 900 }, { width: 390, height: 844 }]) {
    await page.setViewportSize(viewport);
    await frame.locator("#agent-attach-btn").click();
    const choose = frame.getByRole("button", { name: "Choose files on this device…" });
    if (process.env.PRODUCT_FAULT_PICTURES) {
      await mkdir(process.env.PRODUCT_FAULT_PICTURES, { recursive: true });
      await page.screenshot({ path: `${process.env.PRODUCT_FAULT_PICTURES}/10-assistant-menu-${viewport.width}.png` });
    }
    const chooserPromise = page.waitForEvent("filechooser", { timeout: 5000 });
    chooserPromise.catch(() => {});
    await choose.click({ timeout: 4000 });
    const chooser = await chooserPromise;
    assert.equal(chooser.isMultiple(), true, "ordinary pointer click opens the native multiple-file chooser");
    await chooser.setFiles({ name: "size-check.md", mimeType: "text/markdown", buffer: Buffer.alloc(1_000_000, 97) });
    await frame.locator("[data-agent-attachments]").getByText("1.0 MB", { exact: false }).waitFor();
    if (process.env.PRODUCT_FAULT_PICTURES) {
      await mkdir(process.env.PRODUCT_FAULT_PICTURES, { recursive: true });
      await page.screenshot({ path: `${process.env.PRODUCT_FAULT_PICTURES}/10-assistant-${viewport.width}.png` });
    }
    await frame.locator("[data-attach-remove]").click();
    await frame.locator("#agent-attach-btn").click();
    await page.keyboard.press("Escape");
    await frame.locator("[data-agent-attach-menu]").waitFor({ state: "hidden" });
  }
  await page.setViewportSize({ width: 1280, height: 900 });
  let rows = frame.locator(".agent-msg");
  await rows.nth(3).waitFor({ state: "attached" });
  const sent = rows.nth(0), received = rows.nth(1);
  assert.equal(await sent.getAttribute("data-role"), "user");
  assert.equal(await received.getAttribute("data-role"), "agent");
  await copyThroughHome(sent.locator("[data-copy-message]"), typed, "sent message", sent);
  await copyThroughHome(received.locator("[data-copy-message]"), reply, "received message", received);
  await copyThroughHome(received.locator(".agent-md-copy"), "const answer = 42;", "code block", received);

  stage = "cancelled copy";
  await resetClipboard("clipboard before cancel");
  await sent.hover();
  await sent.locator("[data-copy-message]").click();
  await promptRoot().waitFor({ state: "visible", timeout: 3000 });
  await page.locator("#home-clipboard-cancel").click();
  await status(sent.locator("[data-copy-message]")).filter({ hasText: "Copy cancelled." }).waitFor({ timeout: 3000 });
  assert.equal(await clipboard(), "clipboard before cancel", "a cancelled copy leaves the clipboard alone");

  stage = "oversized copy";
  const long = rows.nth(3);
  await long.hover();
  await long.locator("[data-copy-message]").click();
  await status(long.locator("[data-copy-message]")).filter({ hasText: "Too long to copy." }).waitFor({ timeout: 3000 });
  assert.equal(await promptRoot().isVisible(), false, "an oversized copy is refused before Home is asked");

  stage = "pasted-text editor";
  await frame.locator("#agent-composer-input").evaluate((input, text) => {
    const data = new DataTransfer();
    data.setData("text/plain", text);
    input.focus();
    input.dispatchEvent(new ClipboardEvent("paste", { clipboardData: data, bubbles: true, cancelable: true }));
  }, pasted);
  // Headless Brave delivers no pointer events to the chip at the composer's
  // position in this nested fixture, so the editor is opened by a DOM click;
  // what is under test is its Copy, which is clicked for real below.
  await frame.locator("[data-attach-open]").evaluate(chip => chip.click());
  await copyThroughHome(frame.locator("[data-paste-copy]"), pasted, "pasted-text editor");
  assert.deepEqual(await page.evaluate(() => window.__home.written), [typed, reply, "const answer = 42;", pasted],
    "Home wrote only what was confirmed");

  stage = "streaming reply";
  fixture.run = "open";
  frame = await open(streamingRoom);
  const live = frame.locator(".agent-msg-agent.is-streaming");
  await live.filter({ hasText: "first part." }).waitFor({ timeout: 10000 });
  await copyThroughHome(live.locator("[data-copy-message]"), streamed.join(""), "streaming reply", live);

  stage = "partial reply kept after the stream ends";
  fixture.run = "unknown";
  const kept = frame.locator(".agent-msg-agent").last();
  await frame.locator(".agent-msg-agent.is-streaming").waitFor({ state: "detached", timeout: 10000 });
  await copyThroughHome(kept.locator("[data-copy-message]"), streamed.join(""), "partial reply", kept);

  const written = await page.evaluate(() => window.__home.written);
  assert.deepEqual(written, [streamed.join(""), streamed.join("")], "Home wrote only what was confirmed");

  stage = "Home page from before the update";
  frame = await open(savedRoom, "?home=before-update");
  rows = frame.locator(".agent-msg");
  await rows.nth(3).waitFor({ state: "attached" });
  const stale = rows.nth(1);
  await stale.hover();
  await stale.locator("[data-copy-message]").click();
  const staleStatus = status(stale.locator("[data-copy-message]"));
  await staleStatus.waitFor({ timeout: 3000 });
  assert.equal(await staleStatus.textContent(), "Reload Home to copy.", "Copy under the old Home page says to reload Home");
  assert.equal(await promptRoot().isVisible(), false, "the old Home page asks nothing");
  assert.deepEqual(await page.evaluate(() => window.__home.written), [], "the old Home page writes nothing");
  assert.deepEqual(errors, []);
  assert.deepEqual(pageErrors, []);
  console.log("PASS Assistant Copy: sent text, reply Markdown (also mid-stream and a kept partial), code and pasted text reach the clipboard through Home; cancelled and oversized copies say so; under a Home page from before the update Copy says to reload Home");
} catch (error) {
  console.error(`Assistant message copy smoke failed at ${stage}`);
  console.error(JSON.stringify({ errors, pageErrors }, null, 1));
  throw error;
} finally {
  await browser?.close();
  server.close();
}
