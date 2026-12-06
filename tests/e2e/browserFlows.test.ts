import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import { JSDOM } from "jsdom";
import { createNetVoltApp } from "../../server/app.js";
import { makeTempDbPath, makeTestConfig } from "../helpers/testEnv.js";

function installDomEnv(baseUrl: string, cookieJar: Map<string, string>, viewportWidth = 1280) {
  const dom = new JSDOM("<!doctype html><html><body><div id='root'></div></body></html>", {
    url: baseUrl,
  });
  const w = dom.window;
  Object.defineProperty(w, "innerWidth", { value: viewportWidth, configurable: true });
  (w as any).matchMedia = () => ({
    matches: false,
    media: "",
    onchange: null,
    addListener: () => {},
    removeListener: () => {},
    addEventListener: () => {},
    removeEventListener: () => {},
    dispatchEvent: () => false,
  });
  (w as any).ResizeObserver = class {
    observe() {}
    unobserve() {}
    disconnect() {}
  };

  const realFetch = globalThis.fetch.bind(globalThis);
  const browserFetch = async (input: RequestInfo | URL, init: RequestInit = {}) => {
    const rawUrl = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
    const resolvedUrl = rawUrl.startsWith("http") ? rawUrl : `${baseUrl}${rawUrl}`;
    const headers = new Headers(init.headers || {});
    if ((init.credentials ?? "same-origin") === "same-origin" && cookieJar.size > 0) {
      const cookiePairs = Array.from(cookieJar.entries()).map(([k, v]) => `${k}=${v}`);
      headers.set("cookie", cookiePairs.join("; "));
    }
    const res = await realFetch(resolvedUrl, { ...init, headers });
    const setCookies =
      typeof (res.headers as any).getSetCookie === "function"
        ? ((res.headers as any).getSetCookie() as string[])
        : res.headers.get("set-cookie")
        ? [res.headers.get("set-cookie")!]
        : [];
    for (const sc of setCookies) {
      const first = sc.split(";")[0] || "";
      const eq = first.indexOf("=");
      if (eq === -1) continue;
      const name = first.slice(0, eq).trim();
      const val = first.slice(eq + 1).trim();
      if (!val || /Max-Age=0/i.test(sc)) {
        cookieJar.delete(name);
      } else {
        cookieJar.set(name, val);
      }
    }
    return res;
  };

  (globalThis as any).window = w;
  (globalThis as any).document = w.document;
  (globalThis as any).HTMLElement = w.HTMLElement;
  (globalThis as any).Element = w.Element;
  (globalThis as any).Node = w.Node;
  (globalThis as any).Event = w.Event;
  (globalThis as any).MouseEvent = w.MouseEvent;
  (globalThis as any).KeyboardEvent = w.KeyboardEvent;
  (globalThis as any).localStorage = w.localStorage;
  (globalThis as any).sessionStorage = w.sessionStorage;
  (globalThis as any).URL = w.URL;
  (globalThis as any).fetch = browserFetch;
  (globalThis as any).EventSource = class MockEventSource {
    onopen: (() => void) | null = null;
    onerror: (() => void) | null = null;
    constructor(public url: string) {}
    addEventListener() {}
    close() {}
  };

  return {
    dom,
    restoreFetch: () => {
      (globalThis as any).fetch = realFetch;
    },
  };
}

async function waitForText(doc: Document, needle: string, timeoutMs = 6000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    const text = doc.body.textContent || "";
    if (text.includes(needle)) return;
    await new Promise((r) => setTimeout(r, 40));
  }
  throw new Error(`Timed out waiting for DOM text "${needle}". Actual text: ${(doc.body.textContent || "").slice(0, 400)}`);
}

function setReactInputValue(input: HTMLInputElement, value: string) {
  const proto = input.ownerDocument.defaultView!.HTMLInputElement.prototype;
  const setter = Object.getOwnPropertyDescriptor(proto, "value")?.set;
  setter?.call(input, value);
  const tracker = (input as any)._valueTracker;
  if (tracker) tracker.setValue("");
  input.dispatchEvent(new input.ownerDocument.defaultView!.Event("input", { bubbles: true }));
}

function clickButtonByText(doc: Document, label: string) {
  const buttons = Array.from(doc.querySelectorAll("button"));
  const target = buttons.find((b) => (b.textContent || "").includes(label));
  assert.ok(target, `Expected button containing "${label}"`);
  target.click();
}

test("Browser E2E flow: LoginGate -> HTTP-only cookie login -> reload persistence -> lazy route navigation -> Sign Out", async () => {
  const { dir, dbPath } = makeTempDbPath("e2e-browser");
  const prevNodeEnv = process.env.NODE_ENV;
  process.env.NODE_ENV = "production";
  const config = {
    ...makeTestConfig(dir, dbPath),
    isHostedPreview: false,
    isDevPreviewSandbox: false,
    isStandaloneLocal: false,
    bindHost: "127.0.0.1",
    initialAdminPassword: "E2EBrowserStrongPass#2026",
  };

  const { app, close } = await createNetVoltApp(config);
  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = (server.address() as { port: number }).port;
  const baseUrl = `http://127.0.0.1:${port}`;
  const cookieJar = new Map<string, string>();
  let restoreFetch: (() => void) | null = null;

  const cleanupTasks: Array<() => void> = [];

  try {
    // Pass 1: Fresh browser visit -> LoginGate -> Sign In via HTTP-only cookie
    const env1 = installDomEnv(baseUrl, cookieJar, 1280);
    restoreFetch = env1.restoreFetch;
    const React = (await import("react")).default;
    const { createRoot } = await import("react-dom/client");
    const { default: App } = await import("../../src/App.js");

    const root1 = createRoot(env1.dom.window.document.getElementById("root")!);
    cleanupTasks.push(() => {
      try { root1.unmount(); } catch {}
      try { env1.dom.window.close(); } catch {}
    });
    root1.render(React.createElement(App));

    await waitForText(env1.dom.window.document, "Sign In to Cockpit");

    const userInput = env1.dom.window.document.getElementById("login-username") as HTMLInputElement;
    const passInput = env1.dom.window.document.getElementById("login-password") as HTMLInputElement;
    assert.ok(userInput && passInput);
    setReactInputValue(userInput, "admin");
    setReactInputValue(passInput, "E2EBrowserStrongPass#2026");
    await new Promise((r) => setTimeout(r, 50));

    clickButtonByText(env1.dom.window.document, "Sign In to Cockpit");

    await waitForText(env1.dom.window.document, "Launch Scan");
    assert.ok(cookieJar.has("netvolt_sid"), "Expected HttpOnly netvolt_sid cookie stored by browser jar");
    assert.equal(env1.dom.window.document.cookie.includes("netvolt_sid"), false, "Session cookie must not leak to JS document.cookie");
    const storageDump = JSON.stringify(env1.dom.window.localStorage) + JSON.stringify(env1.dom.window.sessionStorage);
    assert.equal(storageDump.includes("netvolt_sid"), false, "Session token must not be written to Web Storage");
    assert.equal(storageDump.includes(cookieJar.get("netvolt_sid") || "__never__"), false, "Raw session secret must not exist in Web Storage");

    // Navigate lazy-loaded views (Discovery, Devices, Settings)
    clickButtonByText(env1.dom.window.document, "Discovery");
    await waitForText(env1.dom.window.document, "Guided Network Discovery");

    clickButtonByText(env1.dom.window.document, "Devices");
    await waitForText(env1.dom.window.document, "No assets discovered yet");

    clickButtonByText(env1.dom.window.document, "Settings");
    await waitForText(env1.dom.window.document, "Settings, Credential Vault");

    root1.unmount();
    env1.dom.window.close();
    restoreFetch();
    restoreFetch = null;

    // Pass 2: Simulate full browser reload at mobile width (390px) — session persists via cookie alone
    const env2 = installDomEnv(baseUrl, cookieJar, 390);
    restoreFetch = env2.restoreFetch;
    const root2 = createRoot(env2.dom.window.document.getElementById("root")!);
    cleanupTasks.push(() => {
      try { root2.unmount(); } catch {}
      try { env2.dom.window.close(); } catch {}
    });
    root2.render(React.createElement(App));

    await waitForText(env2.dom.window.document, "Launch Scan");
    const mobileNav = env2.dom.window.document.querySelector('nav[aria-label="Mobile Primary Navigation"]');
    assert.ok(mobileNav, "Expected responsive mobile navigation bar");

    // Open user menu & click Sign Out -> revokes HttpOnly cookie & returns to LoginGate
    clickButtonByText(env2.dom.window.document, "admin");
    await waitForText(env2.dom.window.document, "Sign Out");
    clickButtonByText(env2.dom.window.document, "Sign Out");

    await waitForText(env2.dom.window.document, "Sign In to Cockpit");
    assert.equal(cookieJar.has("netvolt_sid"), false, "Sign Out must clear HttpOnly netvolt_sid cookie");

    root2.unmount();
    env2.dom.window.close();
  } finally {
    for (const fn of cleanupTasks.reverse()) fn();
    restoreFetch?.();
    process.env.NODE_ENV = prevNodeEnv;
    server.closeAllConnections?.();
    await new Promise<void>((resolve) => server.close(() => resolve()));
    await close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
