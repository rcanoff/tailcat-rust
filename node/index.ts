/// <reference types="node" preserve="true" />
import { types } from 'node:util';
import type { NativeIdentity } from './native';

const native = require('./tailcat_node.node') as typeof import('./native');

/** Only this module can construct an identity. TypeScript's `private` is not enforced at run time. */
const internal = Symbol();

/** Reads the real backing buffer. A subclass can override the inherited `buffer` property. */
const backingBuffer = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(Uint8Array.prototype), 'buffer')!.get!;

/** "tc" plus the unpadded base64 of the 64 KiB that Rust accepts. */
const maxInvitationLength = 2 + Math.ceil((65536 * 4) / 3);

/** Rust error variants reachable from the native calls below. */
const failures = new Map<string, readonly [code: string, message: string]>([
  ['InvalidKey', ['ERR_TAILCAT_INVALID_KEY', 'Invalid key material']],
  ['InvalidAddress', ['ERR_TAILCAT_INVALID_ADDRESS', 'Invalid Tailcat invitation']],
  ['InvalidRegion', ['ERR_TAILCAT_INVALID_REGION', 'Invalid relay region']],
  ['PskRequired', ['ERR_TAILCAT_PSK_REQUIRED', 'Invitation has no pre-shared key']],
  ['UnsupportedHybrid', ['ERR_TAILCAT_UNSUPPORTED_HYBRID', 'Hybrid invitations are not supported']],
]);

/** Builds an error from fixed text only, never from supplied values or an unrecognized native message. */
function failure(variant: string): Error {
  const [code, message] = failures.get(variant) ?? ['ERR_TAILCAT_INTERNAL', 'Native operation failed'];
  return Object.assign(new Error(message), { code });
}

function call<T>(operation: () => T): T {
  try {
    return operation();
  } catch (error) {
    throw failure(error instanceof Error ? error.message : '');
  }
}

/** A node identity. The secret stays in native memory until it is exported. */
export class Identity {
  readonly #native: NativeIdentity;

  private constructor(caller: symbol, identity: NativeIdentity) {
    if (caller !== internal) throw failure('InvalidKey');
    this.#native = identity;
  }

  static generate(): Identity {
    return new Identity(internal, native.NativeIdentity.generate());
  }

  /** Restores an identity from a copy of its 32-byte secret. Shared memory is rejected. */
  static fromSecret(bytes: Uint8Array): Identity {
    // Shared bytes could change during the native read, which also checks the real length.
    if (!types.isUint8Array(bytes) || types.isSharedArrayBuffer(backingBuffer.call(bytes))) {
      throw failure('InvalidKey');
    }
    return new Identity(internal, call(() => native.NativeIdentity.fromSecret(bytes)));
  }

  /** A new copy of the public key that peers use for admission. */
  get publicKey(): Buffer {
    return this.#native.publicKey();
  }

  /** A new copy of the secret. Keep it in secure storage and never log it. */
  exportSecret(): Buffer {
    return this.#native.exportSecret();
  }
}

/**
 * Checks an invitation offline and returns the server's public key. A valid
 * invitation does not establish trust in the server or its embedded relays.
 */
export function validateInvitation(text: string): Buffer {
  if (typeof text !== 'string' || text.length > maxInvitationLength) throw failure('InvalidAddress');
  return call(() => native.validateInvitation(text));
}
