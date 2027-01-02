interface Wait { signal?: AbortSignal; timeoutMs?: number }
interface NativePin { h: string; t: string; 4: string; 6: string; s: number; d: number }
interface Options extends Wait {
    identity?: Identity;
    region?: string;
    relay?: string;
    approved?: string;
    native?: NativePin;
    budget?: number;
}
export interface ClientOptions extends Options { expected?: Uint8Array }
export interface ServerOptions extends Options {}
export function init(source?: string | URL | ArrayBuffer | Uint8Array, wait?: Wait): Promise<void>;
export function validateInvitation(text: string): Uint8Array;
export function fetchDerpMap(options?: Wait & {url?: string | URL}): Promise<string[]>;
export function fastestRegion(regions: readonly string[], wait?: Wait): Promise<string>;
export class Identity {
    private constructor();
    static generate(): Identity;
    static fromSecret(bytes: Uint8Array): Identity;
    readonly publicKey: Uint8Array;
    exportSecret(): Uint8Array;
    close(wait?: Wait): Promise<void>;
}
declare class Endpoint {
    readonly publicKey: Uint8Array;
    drain(timeoutMs: number, options?: {signal?: AbortSignal}): Promise<void>;
    close(wait?: Wait): Promise<void>;
}
export class Client extends Endpoint {
    private constructor();
    static connect(invitation: string, options?: ClientOptions): Promise<Client>;
    dial(port: number, wait?: Wait): Promise<TailcatStream>;
}
export class Server extends Endpoint {
    private constructor();
    static start(options?: ServerOptions): Promise<Server>;
    address(): string;
    allow(key: Uint8Array): Promise<void>;
    revoke(key: Uint8Array): Promise<void>;
    listen(port: number, wait?: Wait): Promise<Listener>;
}
export class Listener {
    private constructor();
    readonly port: number;
    accept(wait?: Wait): Promise<TailcatStream>;
    close(wait?: Wait): Promise<void>;
}
export class TailcatStream {
    private constructor();
    readonly peerKey: Uint8Array;
    read(dst: Uint8Array, wait?: Wait): Promise<number>;
    write(src: Uint8Array, wait?: Wait): Promise<number>;
    finishWriting(wait?: Wait): Promise<void>;
    cancel(): void;
    close(wait?: Wait): Promise<void>;
}
declare class TailcatError extends Error { readonly code: string; protected constructor() }
export class InvalidInputError extends TailcatError {}
export class RelayError extends TailcatError {}
export class HandshakeError extends TailcatError {}
export class AdmissionError extends TailcatError {}
export class StreamError extends TailcatError {}
export class TimeoutError extends TailcatError {}
export class AbortError extends TailcatError {}
export class WasmLoadError extends TailcatError {}
