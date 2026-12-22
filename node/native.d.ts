/** Private add-on contract. Failures carry only a Rust error variant's name, `Aborted` or `InvalidTimeout` as their message. */
export class NativeIdentity {
  private constructor();
  static generate(): NativeIdentity;
  static fromSecret(bytes: Uint8Array): NativeIdentity;
  publicKey(): Buffer;
  exportSecret(): Buffer;
}

export class NativeCancel {
  constructor();
  cancel(): void;
}

export class NativeClient {
  private constructor();
  publicKey(): Buffer;
  drain(ms: number): Promise<void>;
  networkChanged(): Promise<void>;
  close(): Promise<void>;
}

export class NativeServer {
  private constructor();
  publicKey(): Buffer;
  address(): string;
  allow(key: Buffer): Promise<void>;
  revoke(key: Buffer): Promise<void>;
  listen(port: number): Promise<NativeListener>;
  drain(ms: number): Promise<void>;
  networkChanged(): Promise<void>;
  close(): Promise<void>;
}

export class NativeListener {
  private constructor();
  port(): number;
  close(): Promise<void>;
}

export function validateInvitation(text: string): Buffer;

export function startServer(
  identity: NativeIdentity | null,
  region: string | null,
  disableUdp: boolean,
  any: boolean,
  cancel: NativeCancel,
): Promise<NativeServer>;

export function connectClient(
  invitation: string,
  identity: NativeIdentity | null,
  region: string | null,
  disableUdp: boolean,
  cancel: NativeCancel,
): Promise<NativeClient>;
