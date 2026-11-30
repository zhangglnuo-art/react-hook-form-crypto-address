export interface ChainRule {
  name: string;
  pattern: RegExp;
  requiresMemo: boolean;
  memoName: string;
  memoPattern?: RegExp;
}

export type ValidationCode =
  | 'VALID_VERIFIED'
  | 'UNSUPPORTED_CHAIN'
  | 'INVALID_ADDRESS_SYNTAX'
  | 'INVALID_CHECKSUM'
  | 'MISSING_MANDATORY_MEMO'
  | 'INVALID_MEMO_FORMAT'
  | 'ADDRESS_POISONING_ALERT';

export interface ValidationResult {
  valid: boolean;
  code: ValidationCode;
  chain: string;
  message: string;
}

export interface AddressRuleOptions {
  chainField?: string;
  defaultChain?: string;
  trustedAddressField?: string;
  checkAddressOnly?: boolean;
}

export interface MemoRuleOptions {
  chainField?: string;
  defaultChain?: string;
}

export interface ResolverOptions {
  chainField?: string;
  addressField?: string;
  memoField?: string;
  trustedAddressField?: string;
  requireMemo?: boolean;
}

export declare const CHAIN_RULES: Record<string, ChainRule>;
export declare function verifyBase58Check(address: string, alphabet?: string): boolean;
export declare function verifyBech32(address: string, expectedHrp?: string, hasWitnessVer?: boolean): boolean;
export declare function verifyStellarStrKey(address: string): boolean;
export declare function verifyTonFriendly(address: string): boolean;
export declare function detectAddressPoisoning(candidate: string, trusted: string): boolean;
export declare function validateCryptoAddress(
  chain: string,
  address: string,
  memo?: string,
  trustedAddress?: string
): ValidationResult;
export declare function validateCryptoAddressRule(
  options?: AddressRuleOptions
): (value: string, formValues?: Record<string, unknown>) => true | string;
export declare function validateMemoRule(
  options?: MemoRuleOptions
): (memoValue: string, formValues?: Record<string, unknown>) => true | string;
export declare function cryptoAddressResolver<TFieldValues extends Record<string, unknown>>(
  options?: ResolverOptions
): (values: TFieldValues) => Promise<{ values: TFieldValues | Record<string, never>; errors: Record<string, { type: string; message: string }> }>;
