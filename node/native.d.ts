/**
 * Private add-on contract. Failures carry only a Rust error variant's name, `Aborted`,
 * `InvalidTimeout`, `Io` or `PermissionDenied` as their message.
 */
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
  dial(port: number, cancel: NativeCancel): Promise<NativeStream>;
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
  accept(cancel: NativeCancel): Promise<NativeStream>;
  close(): Promise<void>;
}

/** Allows one pending call in each direction. */
export class NativeStream {
  private constructor();
  peerKey(): Buffer;
  /** Checks a stream that was just delivered, while no other call is pending. */
  isOpen(): boolean;
  /** Resolves to `null` once the peer has finished writing. */
  read(): Promise<Buffer | null>;
  /** Copies at most 64 KiB before it returns, then waits until all of it is queued. */
  write(chunk: Uint8Array): Promise<void>;
  end(): Promise<void>;
  /** Ends pending calls, then releases the connection. */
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
