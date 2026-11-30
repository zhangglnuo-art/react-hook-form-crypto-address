# react-hook-form-crypto-address

Zero-dependency **React Hook Form v7+** `resolver` and `register()` field validation rules for deterministic multi-chain cryptocurrency address checksum verification, conditional custodial Destination Tag / Memo checks, and lookalike address-poisoning detection across 12 core blockchain families (`EVM`, `BTC`, `SOL`, `XRP`, `XLM`, `ATOM`, `TON`, `TRX`, `SUI`, `APT`, `HBAR`, `EOS`).

Built by [AllSwap Multi-Chain Address & Memo Validator](https://allswap.io/tools/address-validator) · Engineering guides: [AllSwap Learning Center](https://allswap.io/learn) · Docs: [AllSwap Developer Documentation](https://allswap.io/docs).

## Features

- **Protocol-Level Checksums (Zero Dependencies)**:
  - `BTC`: Double SHA-256 `Base58Check` (`1...`, `3...`) plus `Bech32` (`bc1q...`) and `Bech32m` (`bc1p...`)
  - `TRX` & `XRP`: Standard TVM and XRPL custom-alphabet `Base58Check`
  - `XLM` & `TON`: `CRC16-XModem` verification for Stellar StrKey (`G...`) and bounceable TON (`EQ...`/`UQ...`)
  - `ATOM`: Cosmos `Bech32` GF(32) polymod checksum (`cosmos1...`)
- **Conditional Custodial Tag / Memo Rules**: Automatically requires valid numeric Destination Tags or Memos when `chain` is `XRP`, `XLM`, `ATOM`, `TON`, `HBAR`, or `EOS`.
- **Vanity Address-Poisoning Guard**: Flags lookalike candidate strings matching a trusted counterparty prefix/suffix while differing in interior characters.

## Installation

```bash
npm install react-hook-form-crypto-address react-hook-form
```

## Usage with `useForm` Resolver

```tsx
import { useForm } from "react-hook-form";
import { cryptoAddressResolver } from "react-hook-form-crypto-address";

interface PayoutValues {
  chain: string;
  address: string;
  memo: string;
  trustedAddress?: string;
}

export function PayoutForm() {
  const {
    register,
    handleSubmit,
    formState: { errors },
  } = useForm<PayoutValues>({
    defaultValues: { chain: "XRP", address: "", memo: "" },
    resolver: cryptoAddressResolver(),
  });

  return (
    <form onSubmit={handleSubmit(console.log)}>
      <input {...register("chain")} />
      <input {...register("address")} />
      {errors.address && <span>{errors.address.message}</span>}
      <input {...register("memo")} />
      {errors.memo && <span>{errors.memo.message}</span>}
      <button type="submit">Validate Transfer</button>
    </form>
  );
}
```

## Usage with Per-Field `register()` Rules

```tsx
import { useForm } from "react-hook-form";
import { validateCryptoAddressRule, validateMemoRule } from "react-hook-form-crypto-address";

const { register } = useForm({ defaultValues: { chain: "BTC", address: "", memo: "" } });

<input {...register("address", { validate: validateCryptoAddressRule() })} />
<input {...register("memo", { validate: validateMemoRule() })} />
```
