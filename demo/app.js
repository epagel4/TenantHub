// SPA mínima para demonstrar o fluxo da Fase 2 no browser. Tokens ficam só em memória (somem no F5).
// O verifier PKCE e o state precisam sobreviver ao redirect, então vão para o sessionStorage e são
// apagados logo no retorno. Uma SPA de produção poderia trocar isto por um BFF.
const AS = "http://localhost:9000";
const API = "http://localhost:8000";
const CLIENT = "tenanthub-spa";
const REDIRECT = "http://127.0.0.1:5173/callback";

let tokens = null;
let previousRefresh = null;
const $ = (id) => document.getElementById(id);

const b64url = (bytes) => btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const random = (n) => b64url(crypto.getRandomValues(new Uint8Array(n)));
const claims = (jwt) => JSON.parse(atob(jwt.split(".")[1].replace(/-/g, "+").replace(/_/g, "/")));
const show = (value) => { $("out").textContent = typeof value === "string" ? value : JSON.stringify(value, null, 2); };

async function signIn() {
  const verifier = random(32);
  const challenge = b64url(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier)));
  const state = random(16);
  sessionStorage.setItem("pkce", JSON.stringify({ verifier, state }));
  const url = new URL(AS + "/oauth2/authorize");
  Object.entries({
    response_type: "code", client_id: CLIENT, redirect_uri: REDIRECT, scope: "openid profile",
    state, code_challenge: challenge, code_challenge_method: "S256", tenant: $("tenant").value,
  }).forEach(([k, v]) => url.searchParams.set(k, v));
  location.assign(url);
}

async function token(params) {
  const r = await fetch(AS + "/oauth2/token", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ client_id: CLIENT, ...params }),
  });
  return { status: r.status, body: await r.json() };
}

async function handleCallback() {
  const params = new URLSearchParams(location.search);
  const saved = JSON.parse(sessionStorage.getItem("pkce") || "null");
  sessionStorage.removeItem("pkce");
  history.replaceState(null, "", "/"); // o code não fica na barra nem no histórico
  if (params.get("error")) return show("Erro do authorize: " + params.get("error"));
  if (!saved || params.get("state") !== saved.state) return show("state inválido: possível CSRF no retorno, login descartado.");
  const r = await token({ grant_type: "authorization_code", code: params.get("code"), redirect_uri: REDIRECT, code_verifier: saved.verifier });
  if (r.status !== 200) return show(r);
  setTokens(r.body);
}

function setTokens(t) {
  tokens = t;
  $("login").hidden = true;
  $("session").hidden = false;
  const c = claims(t.access_token);
  $("claims").textContent = JSON.stringify({ sub: c.sub, tid: c.tid, plan: c.plan, roles: c.roles, exp: new Date(c.exp * 1000).toLocaleTimeString() }, null, 2);
}

async function call(spec) {
  const [method, path] = spec.split(" ");
  const r = await fetch(API + path, {
    method,
    headers: { Authorization: "Bearer " + tokens.access_token, "Content-Type": "application/json" },
    body: method === "POST" ? JSON.stringify({ name: "Projeto criado pela SPA" }) : undefined,
  });
  const text = await r.text();
  show(`${r.status} · RateLimit: ${r.headers.get("RateLimit") ?? "-"} · X-Request-Id: ${r.headers.get("X-Request-Id") ?? "-"}\n\n${text}`);
}

async function rotate() {
  previousRefresh = tokens.refresh_token;
  const r = await token({ grant_type: "refresh_token", refresh_token: tokens.refresh_token });
  if (r.status !== 200) return show(r);
  setTokens(r.body);
  show("Refresh rotacionado: o token anterior não vale mais. Tente 'Reusar refresh antigo'.");
}

async function reuse() {
  if (!previousRefresh) return show("Rotacione primeiro para ter um refresh antigo.");
  const attack = await token({ grant_type: "refresh_token", refresh_token: previousRefresh });
  const legit = await token({ grant_type: "refresh_token", refresh_token: tokens.refresh_token });
  show({
    "reuso do refresh antigo": attack,
    "refresh atual (legítimo) logo depois": legit,
    conclusao: "o reuso revogou a família inteira: faça login de novo",
  });
}

document.addEventListener("DOMContentLoaded", () => {
  $("signin").addEventListener("click", signIn);
  $("refresh").addEventListener("click", rotate);
  $("reuse").addEventListener("click", reuse);
  $("signout").addEventListener("click", () => { tokens = null; location.assign("/"); });
  document.querySelectorAll("[data-call]").forEach((b) => b.addEventListener("click", () => call(b.dataset.call)));
  if (location.pathname === "/callback") handleCallback();
});
