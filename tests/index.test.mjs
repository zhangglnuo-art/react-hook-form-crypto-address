import test from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import {
  validateCryptoAddress,
  validateCryptoAddressRule,
  validateMemoRule,
  cryptoAddressResolver
} from '../dist/index.mjs';

const require = createRequire(import.meta.url);
const cjs = require('../dist/index.cjs');

test('valid checksums across BTC, TRX, XRP, XLM, ATOM, TON', () => {
  assert.equal(validateCryptoAddress('BTC', '12ZEw5Hcv1hTb6YUQJ69y1V7uhcoDz92PH').valid, true);
  assert.equal(validateCryptoAddress('BTC', 'bc1qzyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3h8ffkz').valid, true);
  assert.equal(validateCryptoAddress('BTC', 'bc1pyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3qfpjpqe').valid, true);
  assert.equal(validateCryptoAddress('TRX', 'TBXSw8fM4jpQkGc6zZjsVABFpVN7UvXPdV').valid, true);
  assert.equal(validateCryptoAddress('XRP', 'rpZNAnHcvr6TbaY7QJa9yrVfu6coDz9pPH', '1048576').valid, true);
  assert.equal(validateCryptoAddress('XLM', 'GARCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCFRVX', 'custody-1').valid, true);
  assert.equal(validateCryptoAddress('ATOM', 'cosmos1zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3pahzj0', 'memo').valid, true);
  assert.equal(validateCryptoAddress('TON', 'EQAiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIp3C', 'tag').valid, true);
});

test('corrupted checksums rejected cleanly', () => {
  assert.equal(validateCryptoAddress('BTC', '12ZEw5Hcv1hTb6YUQJ69y1V7uhcoDz92PJ').code, 'INVALID_CHECKSUM');
  assert.equal(validateCryptoAddress('BTC', 'bc1qzyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3h8ffkx').code, 'INVALID_CHECKSUM');
  assert.equal(validateCryptoAddress('XRP', 'rpZNAnHcvr6TbaY7QJa9yrVfu6coDz9pPA', '1048576').code, 'INVALID_CHECKSUM');
  assert.equal(validateCryptoAddress('XLM', 'GARCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCFRVY', 'memo').code, 'INVALID_CHECKSUM');
});

test('React Hook Form resolver handles conditional XRP Destination Tag and address poisoning', async () => {
  const resolver = cryptoAddressResolver();
  const missingTag = await resolver({
    chain: 'XRP',
    address: 'rpZNAnHcvr6TbaY7QJa9yrVfu6coDz9pPH',
    memo: ''
  });
  assert.equal(missingTag.errors.memo.type, 'MISSING_MANDATORY_MEMO');

  const ok = await resolver({
    chain: 'XRP',
    address: 'rpZNAnHcvr6TbaY7QJa9yrVfu6coDz9pPH',
    memo: '1048576'
  });
  assert.deepEqual(ok.errors, {});

  const poisoned = await resolver({
    chain: 'EVM',
    address: '0x111222222222222222222222222222222222abcd',
    memo: '',
    trustedAddress: '0x111111111111111111111111111111111111abcd'
  });
  assert.equal(poisoned.errors.address.type, 'ADDRESS_POISONING_ALERT');
});

test('React Hook Form field validate rules & CommonJS export work identically', () => {
  const addrRule = validateCryptoAddressRule();
  const memoRule = validateMemoRule();
  assert.equal(addrRule('bc1qzyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3h8ffkz', { chain: 'BTC' }), true);
  assert.equal(typeof addrRule('bc1qzyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3h8ffkx', { chain: 'BTC' }), 'string');
  assert.equal(typeof memoRule('', { chain: 'XRP' }), 'string');
  assert.equal(memoRule('', { chain: 'BTC' }), true);
  assert.equal(cjs.validateCryptoAddress('BTC', 'bc1qzyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3h8ffkz').valid, true);
});
