// Verifies an exported block with the browser build, then bends one vote and checks it is refused.
import fs from 'node:fs';
const [,, wasmPath, blockPath] = process.argv;
const { instance } = await WebAssembly.instantiate(fs.readFileSync(wasmPath), {});
const x = instance.exports, file = fs.readFileSync(blockPath);
new Uint8Array(x.memory.buffer, x.mb_file(), file.length).set(file);
const n = x.mb_load(file.length); if (n < 0) throw new Error('bad file ' + n);
let t = performance.now(); const ok = x.mb_check(0, n); t = performance.now() - t;
x.mb_flip(5, 60); const ok2 = x.mb_check(0, n);
console.log(JSON.stringify({ votes: n, valid: ok, ms: +t.toFixed(1), hashes: x.mb_hashes() / 2, valid_after_bending_one: ok2 }));
process.exit(ok === n && ok2 === n - 1 ? 0 : 1);
