/** Private add-on contract. Failures carry only the Rust error variant's name as their message. */
export class NativeIdentity {
  private constructor();
  static generate(): NativeIdentity;
  static fromSecret(bytes: Uint8Array): NativeIdentity;
  publicKey(): Buffer;
  exportSecret(): Buffer;
}

export function validateInvitation(text: string): Buffer;
