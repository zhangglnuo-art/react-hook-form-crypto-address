import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const dist = path.join(root, 'dist');
fs.mkdirSync(dist, { recursive: true });

const esm = fs.readFileSync(path.join(root, 'src/index.mjs'), 'utf8');
fs.writeFileSync(path.join(dist, 'index.mjs'), esm, 'utf8');
fs.copyFileSync(path.join(root, 'src/index.d.ts'), path.join(dist, 'index.d.ts'));

// Convert ESM exports cleanly to CommonJS for dual-module npm compatibility
const cjs = esm
  .replace(/export const /g, 'const ')
  .replace(/export function /g, 'function ')
  + `\nmodule.exports = { CHAIN_RULES, verifyBase58Check, verifyBech32, verifyStellarStrKey, verifyTonFriendly, detectAddressPoisoning, validateCryptoAddress, validateCryptoAddressRule, validateMemoRule, cryptoAddressResolver };\n`;
fs.writeFileSync(path.join(dist, 'index.cjs'), cjs, 'utf8');
console.log('Built dist/index.mjs, dist/index.cjs, dist/index.d.ts');
