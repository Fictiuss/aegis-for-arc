import { readFile } from "node:fs/promises";

import { hashPolicy, parsePolicy } from "../src/index.js";

const path = process.argv[2];
if (path === undefined) {
  throw new Error("Usage: npm run policy:hash -- <policy.json>");
}

const policy = parsePolicy(JSON.parse(await readFile(path, "utf8")));
console.log(hashPolicy(policy));
