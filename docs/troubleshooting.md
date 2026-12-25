# Troubleshoot a Tailcat connection

Find the first step that failed. Check one endpoint at a time without logging private keys, invitation strings, addresses or application data.

## The package will not load

**Node.js or Bun:** `ERR_TAILCAT_NATIVE_PACKAGE` usually means the binary is missing or incompatible. Reinstall with optional dependencies enabled on the target machine. Check CPU architecture and glibc on Linux. See the [complete error table](javascript.md#errors).

**Swift:** a missing archive or checksum mismatch can mean the selected tag has no matching signed XCFramework. Check [package resolution](ios.md#troubleshoot-package-resolution) instead of disabling verification.

## The invitation is rejected

If Swift reports `.unapprovedRelay`, the invitation contains embedded relay destinations. Changing the client's map URL will not repair it. [Issue a map-based invitation](guide.md#how-do-i-pair-a-nodejs-or-bun-server-with-a-swift-client). Replace old invitations after restarting a JavaScript server.

## Connect succeeds but dial fails

Relay registration does not prove that the PSK matches, that the server admits this key or that a listener is ready. Check the enrolled identity, current invitation, virtual port and free connection slots. Release streams you have finished using.

## The path stays relayed

A relayed stream is encrypted and usable. Direct UDP may be blocked by NAT, a proxy or policy. Check [network requirements](nat.md) before changing any firewall rules.

## A reply hangs or ends early

If the peer waits for EOF, finish the writing half before reading the reply. Read until your message is complete rather than assuming a single read returns it. After a timeout, ask the peer which operation completed before retrying. Draining local writes is not proof of delivery.
