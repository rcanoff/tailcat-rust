/// <reference types="node" preserve="true" />
import { addAbortListener } from 'node:events';
import { dirname, join } from 'node:path';
import { Duplex } from 'node:stream';
import { types } from 'node:util';
import type * as Native from './native';
import type {
  NativeCancel,
  NativeClient,
  NativeIdentity,
  NativeListener,
  NativeServer,
  NativeStream,
} from './native';

/** The packages with a prebuilt add-on, by operating system and CPU. */
const targets: Record<string, string> = {
  'darwin-arm64': 'darwin-arm64',
  'darwin-x64': 'darwin-x64',
  'linux-arm64': 'linux-arm64-gnu',
  'linux-x64': 'linux-x64-gnu',
  'win32-x64': 'win32-x64-msvc',
};

function usesGlibc(): boolean {
  const report = process.report as typeof process.report & { excludeNetwork?: boolean | undefined };
  const { excludeNetwork } = report;
  // Otherwise Node looks up the host name of every open connection.
  report.excludeNetwork = true;
  try {
    const { header } = report.getReport() as { header: { glibcVersionRuntime?: string } };
    return header.glibcVersionRuntime !== undefined;
  } finally {
    report.excludeNetwork = excludeNetwork;
  }
}

/** Loads the add-on from this platform's package, which must have this package's exact version. */
function loadNative(): typeof Native {
  const root: { name: string; version: string } = require('../package.json');
  const target = targets[`${process.platform}-${process.arch}`];
  if (!target || (process.platform === 'linux' && !usesGlibc())) {
    throw Object.assign(new Error(`${root.name} does not support this platform`), {
      code: 'ERR_TAILCAT_UNSUPPORTED_PLATFORM',
    });
  }
  const packageName = `@rcanoff/${root.name}-${target}`;
  let cause: unknown;
  try {
    const manifest = require.resolve(`${packageName}/package.json`);
    const { name, version } = require(manifest);
    // By path, because a second package lookup could find another copy in a parent directory.
    if (name === packageName && version === root.version) return require(join(dirname(manifest), 'tailcat_node.node'));
  } catch (error) {
    cause = error;
  }
  throw Object.assign(
    new Error(`${packageName}@${root.version} is not installed correctly. Reinstall with optional dependencies.`, { cause }),
    { code: 'ERR_TAILCAT_NATIVE_PACKAGE' },
  );
}

const native = loadNative();

/** Only this module can construct a handle. TypeScript's `private` is not enforced at run time. */
const internal = Symbol();

/** An accessor read straight from the platform. Objects can shadow the inherited property. */
function accessor(prototype: object, name: string): (this: unknown) => unknown {
  return Object.getOwnPropertyDescriptor(prototype, name)!.get!;
}
const typedArray: object = Object.getPrototypeOf(Uint8Array.prototype);
const backingBuffer = accessor(typedArray, 'buffer');
const realOffset = accessor(typedArray, 'byteOffset');
const realLength = accessor(typedArray, 'length');
const abortedState = accessor(AbortSignal.prototype, 'aborted');

/** "tc" plus the unpadded base64 of the 64 KiB that Rust accepts. */
const maxInvitationLength = 2 + Math.ceil((65536 * 4) / 3);
const keyLength = 32;
/** The most bytes in one native write, and the point where each stream queue applies backpressure. */
const maxTransfer = 64 * 1024;
const maxPendingChanges = 32;
const maxTimeoutMs = 2 ** 31 - 1;

const clientOptionNames: readonly PropertyKey[] = ['identity', 'region', 'udp', 'signal'];
const serverOptionNames: readonly PropertyKey[] = [...clientOptionNames, 'admission'];
const streamOptionNames: readonly PropertyKey[] = ['signal'];

/** Failures raised below, plus the Rust error variants reachable from the native calls. */
const failures = new Map<string, readonly [code: string, message: string]>([
  ['Aborted', ['ABORT_ERR', 'The operation was aborted']],
  ['InvalidOptions', ['ERR_TAILCAT_INVALID_OPTIONS', 'Invalid options']],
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
  ['ConnectionRefused', ['ERR_TAILCAT_CONNECTION_REFUSED', 'Connection refused']],
  ['PermissionDenied', ['ERR_TAILCAT_PERMISSION_DENIED', 'Peer access was revoked']],
  ['Io', ['ERR_TAILCAT_IO', 'Stream connection failed']],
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

function requirePort(port: number, lowest: 0 | 1): void {
  if (!Number.isInteger(port) || port < lowest || port > 65535) throw failure('InvalidPort');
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

function isAborted(signal: AbortSignal | undefined): boolean {
  return signal !== undefined && abortedState.call(signal) === true;
}

/** Returns the handle that only a genuine identity holds. */
let identityHandle: (value: unknown) => NativeIdentity;
/** Gives `Server` access to the private constructor of `Listener`. */
let createListener: (listener: NativeListener, streams: OpenStreams) => Listener;
/** Gives `OpenStreams` access to the private constructor of `TailcatStream`. */
let createStream: (stream: NativeStream, streams: OpenStreams) => TailcatStream;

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

/** Releases a native result that will not be delivered. Nobody waits for it, so a failed close is ignored. */
async function dispose(result: NativeClient | NativeServer | NativeStream): Promise<void> {
  await result.close().catch(() => {});
}

/**
 * Runs a native call that `signal` can cancel. The signal is no longer observed
 * when this settles, so the caller checks it again and then delivers the result
 * without waiting in between.
 */
async function launch<T>(signal: AbortSignal | undefined, start: (cancel: NativeCancel) => Promise<T>): Promise<T> {
  if (isAborted(signal)) throw failure('Aborted');
  const cancel = new native.NativeCancel();
  if (!signal) return settle(() => start(cancel));
  const listener = addAbortListener(signal, () => cancel.cancel());
  try {
    return await settle(() => start(cancel));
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
  readonly #streams: OpenStreams;
  #closed: Promise<void> | undefined;

  private constructor(caller: symbol, client: NativeClient) {
    if (caller !== internal) throw failure('InvalidOptions');
    this.#native = client;
    this.#streams = new OpenStreams(client);
  }

  /** Connects to the server that issued the invitation. Embedded relays need a matching `region`. */
  static async connect(invitation: string, options?: ClientOptions): Promise<Client> {
    requireInvitation(invitation);
    const { identity, region, disableUdp, signal } = readOptions(options, clientOptionNames);
    const client = await launch(signal, (cancel) =>
      native.connectClient(invitation, identity, region, disableUdp, cancel),
    );
    if (!isAborted(signal)) return new Client(internal, client);
    await dispose(client);
    throw failure('Aborted');
  }

  /** A new copy of the public key that the server must allow. */
  get publicKey(): Buffer {
    return call(() => this.#native.publicKey());
  }

  /**
   * Opens a stream to a server port from 1 to 65535. `signal` cancels only the
   * dial, not the stream.
   */
  async dial(port: number, options?: { signal?: AbortSignal }): Promise<TailcatStream> {
    requirePort(port, 1);
    const { signal } = readOptions(options, streamOptionNames);
    const dialed = await launch(signal, (cancel) => this.#native.dial(port, cancel));
    const refusal = this.#streams.refusal(dialed, signal);
    if (!refusal) return this.#streams.add(dialed);
    await dispose(dialed);
    throw failure(refusal);
  }

  /**
   * Waits up to `timeoutMs` until every stream has ended its sending side and
   * sent its data. Call `end()` or `destroy()` on each stream first: this does
   * not flush a stream that stays open, but times out. Success does not confirm
   * that the peer's application received the data.
   */
  drain(timeoutMs: number): Promise<void> {
    return drain(this.#native, timeoutMs);
  }

  /** Schedules recovery after the device wakes or changes network. */
  networkChanged(): Promise<void> {
    return settle(() => this.#native.networkChanged());
  }

  /**
   * Cancels pending operations, destroys unfinished streams and releases the
   * endpoint. Those streams emit `close` without `error`, but their pending
   * writes fail. Every call returns the same promise.
   */
  close(): Promise<void> {
    return (this.#closed ??= settle(() => {
      this.#streams.close();
      return this.#native.close();
    }));
  }
}

/** A server that admits only allowed keys, unless it was started with `admission: 'any'`. */
export class Server {
  readonly #native: NativeServer;
  readonly #streams: OpenStreams;
  #closed: Promise<void> | undefined;
  #lastChange: Promise<void> = Promise.resolve();
  #pendingChanges = 0;

  private constructor(caller: symbol, server: NativeServer) {
    if (caller !== internal) throw failure('InvalidOptions');
    this.#native = server;
    this.#streams = new OpenStreams(server);
  }

  static async start(options?: ServerOptions): Promise<Server> {
    const { identity, region, disableUdp, any, signal } = readOptions(options, serverOptionNames);
    const server = await launch(signal, (cancel) => native.startServer(identity, region, disableUdp, any, cancel));
    if (!isAborted(signal)) return new Server(internal, server);
    await dispose(server);
    throw failure('Aborted');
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
   * Denies a peer, in call order with `allow`. Its unfinished streams fail with
   * `ERR_TAILCAT_PERMISSION_DENIED`, and their unread data is discarded. Await
   * it: the change can fail, such as when 32 are already pending.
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
      .then(() => {
        // Before the next change, so that streams admitted by a later `allow` are not affected.
        if (change === 'revoke') this.#streams.revoke(copy);
      })
      .finally(() => this.#pendingChanges--);
    // A failed change is reported to its caller and must not block the next one.
    this.#lastChange = result.catch(() => {});
    return result;
  }

  /** Claims a port from 1 to 65535, or a free one for 0. */
  async listen(port: number): Promise<Listener> {
    requirePort(port, 0);
    return createListener(await settle(() => this.#native.listen(port)), this.#streams);
  }

  /**
   * Waits up to `timeoutMs` until every stream has ended its sending side and
   * sent its data. Call `end()` or `destroy()` on each stream first: this does
   * not flush a stream that stays open, but times out. Success does not confirm
   * that the peer's application received the data.
   */
  drain(timeoutMs: number): Promise<void> {
    return drain(this.#native, timeoutMs);
  }

  /** Schedules recovery after the device wakes or changes network. */
  networkChanged(): Promise<void> {
    return settle(() => this.#native.networkChanged());
  }

  /**
   * Cancels pending operations, destroys unfinished streams and releases the
   * endpoint. Those streams emit `close` without `error`, but their pending
   * writes fail. Every call returns the same promise.
   */
  close(): Promise<void> {
    return (this.#closed ??= settle(() => {
      this.#streams.close();
      return this.#native.close();
    }));
  }
}

/** A claimed port on a server. */
export class Listener {
  readonly #native: NativeListener;
  /** The server's streams, which also keep the server running. */
  readonly #streams: OpenStreams;
  #closed: Promise<void> | undefined;
  #accepting = false;

  static {
    createListener = (listener, streams) => new Listener(internal, listener, streams);
  }

  private constructor(caller: symbol, listener: NativeListener, streams: OpenStreams) {
    if (caller !== internal) throw failure('InvalidOptions');
    this.#native = listener;
    this.#streams = streams;
  }

  /** The claimed port, including one chosen automatically. */
  get port(): number {
    return call(() => this.#native.port());
  }

  /**
   * Waits for the next stream from an admitted peer. Only one call can be
   * pending. `signal` cancels only the wait, not the stream.
   */
  async accept(options?: { signal?: AbortSignal }): Promise<TailcatStream> {
    const { signal } = readOptions(options, streamOptionNames);
    if (this.#accepting) throw failure('Capacity');
    this.#accepting = true;
    try {
      for (;;) {
        const accepted = await launch(signal, (cancel) => this.#native.accept(cancel));
        const refusal = this.#closed ? 'Closed' : this.#streams.refusal(accepted, signal);
        if (!refusal) return this.#streams.add(accepted);
        await dispose(accepted);
        // A peer that was revoked or disconnected does not end the wait for the next one.
        if (refusal !== 'Io') throw failure(refusal);
      }
    } finally {
      this.#accepting = false;
    }
  }

  /** Releases the port. Accepted streams stay open. Every call returns the same promise. */
  close(): Promise<void> {
    return (this.#closed ??= settle(() => this.#native.close()));
  }
}

/**
 * The open streams of one endpoint. Every listener and stream holds this object,
 * and through it the endpoint, which would stop if it were garbage collected.
 */
class OpenStreams {
  readonly endpoint: NativeClient | NativeServer;
  /** Peer keys by stream. Weak, so that an abandoned stream is collected, which closes its connection. */
  readonly #peers = new Map<WeakRef<TailcatStream>, Buffer>();
  #closed = false;

  constructor(endpoint: NativeClient | NativeServer) {
    this.endpoint = endpoint;
  }

  /** Why a stream must not reach its caller, if it was aborted, closed, revoked or reset on its way here. */
  refusal(stream: NativeStream, signal: AbortSignal | undefined): 'Aborted' | 'Closed' | 'Io' | undefined {
    if (isAborted(signal)) return 'Aborted';
    if (this.#closed) return 'Closed';
    return stream.isOpen() ? undefined : 'Io';
  }

  /** Wraps a stream for its caller. Synchronous, so that nothing can end the stream before it is returned. */
  add(stream: NativeStream): TailcatStream {
    // Every entry that stays holds one of the endpoint's limited stream slots, which bounds the map.
    for (const ref of this.#peers.keys()) {
      if (ref.deref()?.destroyed ?? true) this.#peers.delete(ref);
    }
    const added = createStream(stream, this);
    this.#peers.set(new WeakRef(added), stream.peerKey());
    return added;
  }

  /** Fails the unfinished streams of a revoked peer and discards their unread data. */
  revoke(peerKey: Buffer): void {
    for (const [ref, key] of this.#peers) {
      const stream = ref.deref();
      if (!stream || !peerKey.equals(key)) continue;
      // An `end` handler can revoke the peer before Node destroys the finished stream.
      const finished = stream.readableEnded && stream.writableFinished;
      stream.destroy(finished ? undefined : failure('PermissionDenied'));
    }
  }

  /** Destroys every stream. An `error` event would report the application's own request as a failure. */
  close(): void {
    this.#closed = true;
    for (const ref of this.#peers.keys()) ref.deref()?.destroy();
  }
}

/**
 * A connection to an authenticated peer. `end()` finishes only the sending side,
 * so a reply can still arrive. The connection is released once both sides have
 * finished, or by `destroy()`, which discards unread data. Handle `error` as for
 * any network stream: a lost connection or a revoked peer is reported there.
 */
export class TailcatStream extends Duplex {
  readonly #native: NativeStream;
  /** Unset once destroyed. */
  #streams: OpenStreams | undefined;

  static {
    createStream = (stream, streams) => new TailcatStream(internal, stream, streams);
  }

  private constructor(caller: symbol, stream: NativeStream, streams: OpenStreams) {
    if (caller !== internal) throw failure('InvalidOptions');
    super({ allowHalfOpen: true, highWaterMark: maxTransfer });
    this.#native = stream;
    this.#streams = streams;
  }

  /** A new copy of the peer's authenticated public key. */
  get peerKey(): Buffer {
    return call(() => this.#native.peerKey());
  }

  /**
   * Returns `null` once destroyed. Node would still return, and emit, the data
   * that it has queued. The type is Node's own: a narrower one would not fit
   * `NodeJS.ReadableStream`.
   */
  override read(size?: number): any {
    return this.#streams ? super.read(size) : null;
  }

  /** Node calls this only when it wants data, and not again until the last call has pushed some. */
  override _read(): void {
    settle(() => this.#native.read()).then(
      (chunk) => {
        if (this.#streams) this.push(chunk);
      },
      (error) => this.destroy(error),
    );
  }

  override _write(chunk: Uint8Array, _encoding: BufferEncoding, callback: (error?: Error | null) => void): void {
    this.#finish(this.#send(chunk), callback);
  }

  async #send(chunk: Uint8Array): Promise<void> {
    const buffer = backingBuffer.call(chunk) as ArrayBufferLike;
    const offset = realOffset.call(chunk) as number;
    const length = realLength.call(chunk) as number;
    const shared = types.isSharedArrayBuffer(buffer);
    let sent = 0;
    // Runs at least once: memory detached while it was queued has no length, but fails here.
    do {
      // Fixed before the wait: the caller can detach or resize its memory once native code has copied it.
      const size = Math.min(maxTransfer, length - sent);
      const part = new Uint8Array(buffer, offset + sent, size);
      // Another thread could change shared memory while native code copies it.
      await settle(() => this.#native.write(shared ? new Uint8Array(part) : part));
      sent += size;
    } while (sent < length);
  }

  override _final(callback: (error?: Error | null) => void): void {
    this.#finish(settle(() => this.#native.end()), callback);
  }

  /** Reports a pending write or end. Once destroyed it always fails, since native code may drop what it accepted. */
  #finish(operation: Promise<void>, callback: (error?: Error | null) => void): void {
    operation.then(
      () => callback(this.#streams ? null : (this.errored ?? failure('Closed'))),
      (error) => callback(this.errored ?? error),
    );
  }

  override _destroy(error: Error | null, callback: (error?: Error | null) => void): void {
    this.#streams = undefined;
    // Only `read` empties Node's queue, and it emits `data` until the stream has emitted `close`.
    this.once('close', () => {
      while (super.read() !== null);
    });
    settle(() => this.#native.close()).then(
      () => callback(error),
      (failed) => callback(error ?? failed),
    );
  }
}
