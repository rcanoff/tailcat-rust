class TailcatError extends Error {
    constructor(code) {
        super(code === 'ABORT_ERR' ? 'The operation was aborted' : code.replaceAll('_', ' ').toLowerCase());
        this.name = new.target.name;
        this.code = code === 'ABORT_ERR' ? code : `ERR_TAILCAT_${code}`;
    }
}
export class InvalidInputError extends TailcatError {}
export class RelayError extends TailcatError {}
export class HandshakeError extends TailcatError {}
export class AdmissionError extends TailcatError {}
export class StreamError extends TailcatError {}
export class TimeoutError extends TailcatError {}
export class AbortError extends TailcatError {}
export class WasmLoadError extends TailcatError {}

const input = new Map(Object.entries({policy:'INVALID_OPTIONS', offer:'INVALID_ADDRESS',
    peer:'INVALID_KEY', port:'INVALID_PORT', timeout:'INVALID_TIMEOUT', region:'INVALID_REGION',
    psk:'PSK_REQUIRED', hybrid:'UNSUPPORTED_HYBRID'}));

// Only internal tags cross the boundary. Never attach a foreign error or abort reason.
export function failure(tag, Stage = StreamError) {
    if (tag instanceof TailcatError) return tag;
    if (input.has(tag)) return new InvalidInputError(input.get(tag));
    switch (tag) {
        case 'wasm-load': return new WasmLoadError('INTERNAL');
        case 'invalid-map': return new RelayError('MAP_UNAVAILABLE');
        case 'unapproved': return new RelayError('UNAPPROVED_RELAY');
        case 'handshake': case 'unavailable': return new RelayError('RELAY_UNAVAILABLE');
        case 'denied': return new AdmissionError('PERMISSION_DENIED');
        case 'cancelled': return new AbortError('ABORT_ERR');
        case 'deadline': return Stage === HandshakeError ? new HandshakeError('TIMED_OUT') : new TimeoutError('TIMED_OUT');
        case 'close-timeout': return new TimeoutError('TIMED_OUT');
        case 'busy': case 'capacity': case 'empty-buffer': return new Stage('CAPACITY');
        case 'finished': case 'closed': return new StreamError('CLOSED');
        case 'state': return new Stage('INTERNAL');
        case 'reset': if (Stage === HandshakeError) return new HandshakeError('CONNECTION_REFUSED');
    }
    if (Stage === RelayError) return new RelayError('RELAY_UNAVAILABLE');
    if (Stage === HandshakeError) return new HandshakeError('DISCOVERY_FAILED');
    return new StreamError('IO');
}
