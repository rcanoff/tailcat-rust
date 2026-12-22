// Compiled, never run: checks the published declarations as a strict consumer.
import { Identity, validateInvitation } from 'tailcat-js';

const identity: Identity = Identity.fromSecret(new Uint8Array(32));
const publicKey: Buffer = identity.publicKey;
const secret: Buffer = Identity.generate().exportSecret();
const serverKey: Buffer = validateInvitation('');
Identity.fromSecret(secret);
publicKey.equals(serverKey);

// @ts-expect-error The public key is read-only.
identity.publicKey = publicKey;
// @ts-expect-error Identities come only from the factories.
new Identity();
// @ts-expect-error A secret is bytes, not text.
Identity.fromSecret('');
// @ts-expect-error Other views would reinterpret the bytes.
Identity.fromSecret(new Uint16Array(16));
// @ts-expect-error An invitation is text.
validateInvitation(publicKey);
