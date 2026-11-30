// Reads URLs (one per line) on stdin and prints the browser engine's results as JSON.
import { readFileSync } from "node:fs";
import { createEngine } from "../web/engine.js";

const dir = new URL("../web/model/", import.meta.url);
const engine = createEngine(
  JSON.parse(readFileSync(new URL("model.json", dir))),
  JSON.parse(readFileSync(new URL("rules.json", dir))),
  new Set(readFileSync(new URL("known_domains.txt", dir), "utf8").split("\n").filter(Boolean)),
);
const urls = readFileSync(0, "utf8").split("\n").filter(Boolean);
console.log(JSON.stringify(urls.map((u) => {
  try { return engine.checkUrl(u); } catch (e) { return { error: e.message }; }
})));
