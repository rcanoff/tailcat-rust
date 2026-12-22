/// <reference types="node" preserve="true" />
import { addAbortListener } from 'node:events';
import { types } from 'node:util';
import type { NativeCancel, NativeClient, NativeIdentity, NativeListener, NativeServer } from './native';

const native = require('./tailcat_node.node') as typeof import('./native');

/** Only this module can construct a handle. TypeScript's `private` is not enforced at run time. */
const internal = Symbol();

/** An accessor read straight from the platform. Objects can shadow the inherited property. */
function accessor(prototype: object, name: string): (this: unknown) => unknown {
  return Object.getOwnPropertyDescriptor(prototype, name)!.get!;
}
const typedArray: object = Object.getPrototypeOf(Uint8Array.prototype);
const backingBuffer = accessor(typedArray, 'buffer');
const realLength = accessor(typedArray, 'length');
const abortedState = accessor(AbortSignal.prototype, 'aborted');

/** "tc" plus the unpadded base64 of the 64 KiB that Rust accepts. */
const maxInvitationLength = 2 + Math.ceil((65536 * 4) / 3);
const keyLength = 32;
const maxPendingChanges = 32;
const maxTimeoutMs = 2 ** 31 - 1;

const clientOptionNames: readonly PropertyKey[] = ['identity', 'region', 'udp', 'signal'];
const serverOptionNames: readonly PropertyKey[] = [...clientOptionNames, 'admission'];

/** Failures raised below, plus the Rust error variants reachable from the native calls. */
const failures = new Map<string, readonly [code: string, message: string]>([
  ['Aborted', ['ABORT_ERR', 'The operation was aborted']],
  ['InvalidOptions', ['ERR_TAILCAT_INVALID_OPTIONS', 'Invalid endpoint options']],
  ['InvalidTimeout', ['ERR_TAILCAT_INVALID_TIMEOUT', 'Invalid timeout']],
  ['InvalidKey', ['ERR_TAILCAT_INVALID_KEY', 'Invalid key material']],
  ['InvalidAddress', ['ERR_TAILCAT_INVALID_ADDRESS', 'Invalid Tailcat invitation']],
  ['InvalidRegion', ['ERR_TAILCAT_INVALID_REGION', 'Invalid relay region']],
  ['InvalidPort', ['ERR_TAILCAT_INVALID_PORT', 'Invalid port']],
  ['PskRequired', ['ERR_TAILCAT_PSK_REQUIRED', 'Invitation has no pre-shared key']],
  ['UnsupportedHybrid', ['ERR_TAILCAT_UNSUPPORTED_HYBRID', 'Hybrid invitations are not supported']],
  ['UnapprovedRelay', ['ERR_TAILCAT_UNAPPROVED_RELAY', 'Invitation relays do not match the trusted region']],
  ['MapUnavailable', ['ERR_TAILCAT_MAP_UNAVAILABLE', 'Relay map or region unavailable']],
  ['RelayUnavailable', ['ERR_TAILCAT_RELAY_UNAVAILABLE', 'Relay connection failed']],
  ['NetworkUnavailable', ['ERR_TAILCAT_NETWORK_UNAVAILABLE', 'Local network setup failed']],
  ['Tls', ['ERR_TAILCAT_TLS', 'Relay TLS authentication failed']],
  ['DiscoveryFailed', ['ERR_TAILCAT_DISCOVERY_FAILED', 'Server did not answer']],
  ['PortInUse', ['ERR_TAILCAT_PORT_IN_USE', 'Port already in use']],
  ['Capacity', ['ERR_TAILCAT_CAPACITY', 'Endpoint capacity reached']],
  ['TimedOut', ['ERR_TAILCAT_TIMED_OUT', 'Operation timed out']],
  ['Closed', ['ERR_TAILCAT_CLOSED', 'Handle is closed']],
]);

/** Builds an error from fixed text only, never from supplied values or an unrecognized native message. */
function failure(variant: string): Error {
  const [code, message] = failures.get(variant) ?? ['ERR_TAILCAT_INTERNAL', 'Native operation failed'];
  const error = Object.assign(new Error(message), { code });
  if (variant === 'Aborted') error.name = 'AbortError';
  return error;
}

function nativeFailure(error: unknown): Error {
  return failure(error instanceof Error ? error.message : '');
}

function call<T>(operation: () => T): T {
  try {
    return operation();
  } catch (error) {
    throw nativeFailure(error);
  }
}

async function settle<T>(operation: () => Promise<T>): Promise<T> {
  try {
    return await operation();
  } catch (error) {
    throw nativeFailure(error);
  }
}

/** Checks the real memory. Shared bytes could change while they are read. */
function requireKey(bytes: Uint8Array): void {
  if (
    !types.isUint8Array(bytes) ||
    types.isSharedArrayBuffer(backingBuffer.call(bytes)) ||
    realLength.call(bytes) !== keyLength
  ) {
    throw failure('InvalidKey');
  }
}

function requireInvitation(text: string): void {
  if (typeof text !== 'string' || text.length > maxInvitationLength) throw failure('InvalidAddress');
}

/** A proxy is refused because its traps could fail or change their answer after this check. */
function isAbortSignal(value: unknown): value is AbortSignal {
  try {
    abortedState.call(value);
    return !types.isProxy(value);
  } catch {
    return false;
  }
}

/** Returns the handle that only a genuine identity holds. */
let identityHandle: (value: unknown) => NativeIdentity;
/** Gives `Server` access to the private constructor of `Listener`. */
let createListener: (listener: NativeListener) => Listener;

/** A node identity. The secret stays in native memory until it is exported. */
export class Identity {
  readonly #native: NativeIdentity;

  static {
    identityHandle = (value) => {
      if (typeof value !== 'object' || value === null || !(#native in value)) throw failure('InvalidKey');
      return value.#native;
    };
  }

  private constructor(caller: symbol, identity: NativeIdentity) {
    if (caller !== internal) throw failure('InvalidKey');
    this.#native = identity;
  }

  static generate(): Identity {
    return new Identity(internal, native.NativeIdentity.generate());
  }

  /** Restores an identity from a copy of its 32-byte secret. Shared memory is rejected. */
  static fromSecret(bytes: Uint8Array): Identity {
    requireKey(bytes);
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
  requireInvitation(text);
  return call(() => native.validateInvitation(text));
}

/** Startup settings. Unknown names and invalid values are rejected before any network activity. */
export interface ClientOptions {
  /** A persistent identity. A new one is generated when omitted. */
  identity?: Identity;
  /**
   * A trusted relay region as Go DERP Region JSON, obtained independently of any
   * invitation. An invitation that embeds relays must match it. The public
   * Tailcat relay map is used when omitted.
   */
  region?: string;
  /** `auto`, the default, looks for a direct path. `disabled` uses only the relay. */
  udp?: 'auto' | 'disabled';
  /** Cancels startup. It has no effect on a running endpoint. */
  signal?: AbortSignal;
}

export interface ServerOptions extends ClientOptions {
  /** Admits every peer that holds the invitation. Only allowed keys are admitted when omitted. */
  admission?: 'any';
}

/**
 * Copies own data properties without running caller code. A proxy or accessor
 * could throw anything or change another option, so both are refused.
 */
function readOptions(options: unknown, names: readonly PropertyKey[]) {
  const own: Record<PropertyKey, unknown> = Object.create(null);
  if (options !== undefined) {
    if (typeof options !== 'object' || options === null || types.isProxy(options)) throw failure('InvalidOptions');
    // Any other prototype could hold settings that would be silently ignored.
    const prototype: unknown = Object.getPrototypeOf(options);
    if (prototype !== null && prototype !== Object.prototype) throw failure('InvalidOptions');
    for (const name of Reflect.ownKeys(options)) {
      const property = Object.getOwnPropertyDescriptor(options, name)!;
      if (!names.includes(name) || !Object.hasOwn(property, 'value')) throw failure('InvalidOptions');
      own[name] = property.value;
    }
  }
  const { identity, region, udp, signal, admission } = own;
  if (
    (udp !== undefined && udp !== 'auto' && udp !== 'disabled') ||
    (admission !== undefined && admission !== 'any') ||
    (signal !== undefined && !isAbortSignal(signal))
  ) {
    throw failure('InvalidOptions');
  }
  if (region !== undefined && typeof region !== 'string') throw failure('InvalidRegion');
  return {
    identity: identity === undefined ? null : identityHandle(identity),
    region: region ?? null,
    disableUdp: udp === 'disabled',
    any: admission === 'any',
    signal,
  };
}

/** Starts an endpoint. One that finishes after an abort is closed instead of delivered. */
async function launch<T extends NativeClient | NativeServer>(
  signal: AbortSignal | undefined,
  start: (cancel: NativeCancel) => Promise<T>,
): Promise<T> {
  if (signal && abortedState.call(signal)) throw failure('Aborted');
  const cancel = new native.NativeCancel();
  if (!signal) return settle(() => start(cancel));
  const listener = addAbortListener(signal, () => cancel.cancel());
  try {
    const endpoint = await settle(() => start(cancel));
    if (!abortedState.call(signal)) return endpoint;
    // The caller asked for an abort, so a failed close must not replace that result.
    await endpoint.close().catch(() => {});
    throw failure('Aborted');
  } finally {
    listener[Symbol.dispose]();
  }
}

async function drain(endpoint: NativeClient | NativeServer, timeoutMs: number): Promise<void> {
  if (!Number.isInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > maxTimeoutMs) throw failure('InvalidTimeout');
  return settle(() => endpoint.drain(timeoutMs));
}

/** A client registered with one server. Registration does not prove that a service is listening. */
export class Client {
  readonly #native: NativeClient;
  #closed: Promise<void> | undefined;

  private constructor(caller: symbol, client: NativeClient) {
    if (caller !== internal) throw failure('InvalidOptions');
    this.#native = client;
  }

  /** Connects to the server that issued the invitation. Embedded relays need a matching `region`. */
  static async connect(invitation: string, options?: ClientOptions): Promise<Client> {
    requireInvitation(invitation);
    const { identity, region, disableUdp, signal } = readOptions(options, clientOptionNames);
    return new Client(
      internal,
      await launch(signal, (cancel) => native.connectClient(invitation, identity, region, disableUdp, cancel)),
    );
  }

  /** A new copy of the public key that the server must allow. */
  get publicKey(): Buffer {
    return call(() => this.#native.publicKey());
  }

  /** Waits up to `timeoutMs` for local writes to be sent. It does not confirm remote delivery. */
  drain(timeoutMs: number): Promise<void> {
    return drain(this.#native, timeoutMs);
  }

  /** Schedules recovery after the device wakes or changes network. */
  networkChanged(): Promise<void> {
    return settle(() => this.#native.networkChanged());
  }

  /** Cancels pending operations and releases the endpoint. Every call returns the same promise. */
  close(): Promise<void> {
    return (this.#closed ??= settle(() => this.#native.close()));
  }
}

/** A server that admits only allowed keys, unless it was started with `admission: 'any'`. */
export class Server {
  readonly #native: NativeServer;
  #closed: Promise<void> | undefined;
  #lastChange: Promise<void> = Promise.resolve();
  #pendingChanges = 0;

  private constructor(caller: symbol, server: NativeServer) {
    if (caller !== internal) throw failure('InvalidOptions');
    this.#native = server;
  }

  static async start(options?: ServerOptions): Promise<Server> {
    const { identity, region, disableUdp, any, signal } = readOptions(options, serverOptionNames);
    return new Server(
      internal,
      await launch(signal, (cancel) => native.startServer(identity, region, disableUdp, any, cancel)),
    );
  }

  /** A new copy of the public key that clients can compare with the invitation. */
  get publicKey(): Buffer {
    return call(() => this.#native.publicKey());
  }

  /** The invitation for clients. It contains a secret, so share it privately and never log it. */
  address(): string {
    return call(() => this.#native.address());
  }

  /**
   * Admits new connections from a peer's public key. Changes apply in call
   * order. At most 32 can be pending.
   */
  allow(key: Uint8Array): Promise<void> {
    return this.#changeAdmission('allow', key);
  }

  /**
   * Denies a peer and closes its streams, in call order with `allow`. Await it:
   * the change can fail, such as when 32 are already pending.
   */
  revoke(key: Uint8Array): Promise<void> {
    return this.#changeAdmission('revoke', key);
  }

  async #changeAdmission(change: 'allow' | 'revoke', key: Uint8Array): Promise<void> {
    requireKey(key);
    if (this.#pendingChanges === maxPendingChanges) throw failure('Capacity');
    // Copied now because the caller can reuse its memory while the change waits.
    const copy = Buffer.alloc(keyLength);
    copy.set(key);
    this.#pendingChanges++;
    const result = this.#lastChange
      .then(() => settle(() => this.#native[change](copy)))
      .finally(() => this.#pendingChanges--);
    // A failed change is reported to its caller and must not block the next one.
    this.#lastChange = result.catch(() => {});
    return result;
  }

  /** Claims a port from 1 to 65535, or a free one for 0. */
  async listen(port: number): Promise<Listener> {
    if (!Number.isInteger(port) || port < 0 || port > 65535) throw failure('InvalidPort');
    return createListener(await settle(() => this.#native.listen(port)));
  }

  /** Waits up to `timeoutMs` for local writes to be sent. It does not confirm remote delivery. */
  drain(timeoutMs: number): Promise<void> {
    return drain(this.#native, timeoutMs);
  }

  /** Schedules recovery after the device wakes or changes network. */
  networkChanged(): Promise<void> {
    return settle(() => this.#native.networkChanged());
  }

  /** Cancels pending operations and releases the endpoint. Every call returns the same promise. */
  close(): Promise<void> {
    return (this.#closed ??= settle(() => this.#native.close()));
  }
}

/** A claimed port on a server. */
export class Listener {
  readonly #native: NativeListener;
  #closed: Promise<void> | undefined;

  static {
    createListener = (listener) => new Listener(internal, listener);
  }

  private constructor(caller: symbol, listener: NativeListener) {
    if (caller !== internal) throw failure('InvalidOptions');
    this.#native = listener;
  }

  /** The claimed port, including one chosen automatically. */
  get port(): number {
    return call(() => this.#native.port());
  }

  /** Releases the port. Every call returns the same promise. */
  close(): Promise<void> {
    return (this.#closed ??= settle(() => this.#native.close()));
  }
}
