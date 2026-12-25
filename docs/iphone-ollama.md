# Chat with Ollama on your Mac from an iPhone

You leave your Mac at home, switch your iPhone to cellular and ask a local model a question. The answer streams into a SwiftUI app. The Mac runs the model; the phone doesn't download it or need a VPN profile.

**Keep Ollama on `127.0.0.1:11434`.** Instead of publishing its API, a small Node.js service accepts one operation from your paired phone: send a prompt to one local model. You don't need a public IP, router port forwarding or a Go sidecar.

[Download the SwiftUI and Node.js example (ZIP)](https://rcanoff.github.io/tailcat-rust/iphone-ollama.zip)

## 1. Run a small model on the Mac

Install [Ollama](https://ollama.com/download/mac), Node.js 22.14 or newer and OpenSSL 3 (`brew install openssl@3`). Quit the Ollama menu bar app if it's already serving. In one terminal, run:

```sh
OLLAMA_HOST=127.0.0.1:11434 OLLAMA_NO_CLOUD=1 ollama serve
```

In another terminal, **inside the unzipped `iphone-ollama` folder**, download a small local model and install the [Node.js library](node.md):

```sh
ollama pull smollm2:135m
npm install tailcat-napi@0.3.2
```

The first download needs internet access. Keep the Mac awake, online and plugged in while you're away. For a more capable model, pull it on the Mac and change `model` in `chat.mjs`. The phone can't choose models or install new ones.

## 2. Build the iPhone app

1. In Xcode 26 or newer, create an **iOS App** using **SwiftUI** and **Swift**, targeting iOS 26 or newer for this example. Choose your signing team for a physical iPhone.
2. In **File → Add Package Dependencies**, enter `https://github.com/rcanoff/tailcat-rust.git`. Choose **Exact Version** `0.2.1` and add **Tailcat** to the app target. The [Swift package](ios.md) includes the signed native library.
3. Replace the contents of the generated `ContentView.swift` with the downloaded file. Keep the generated app entry point. Run on the iPhone.

The app creates a device identity in memory. **Only the public key goes to the Mac.** Tap **Share public key**, send it to your Mac and compare the entire key on both screens before enrolling it.

## 3. Pair while the devices are together

From the same folder on the Mac, run:

```sh
bash serve.sh
```

Paste the verified public key. When OpenSSL asks for an export password, choose a strong one-time password and repeat it. The script creates a private certificate authority for this session, admits just that phone and prints the path to `pairing.json`.

1. In Finder, use **Go → Go to Folder** to locate the file. AirDrop **only `pairing.json`** directly to your iPhone. Verify the sender and save it under **On My iPhone**, not a shared folder.
2. Enter the export password in the app, tap **Choose pairing file** and open the file. Delete the transferred file from Files and Recently Deleted after import.

**Treat the entire file as a password.** It contains the invitation, the Mac's trust anchor and the phone's password-protected TLS identity. The password protects the identity, not the invitation. Don't send it through a public link, print its contents or install a system-wide trust profile.

## 4. Try Wi-Fi, then cellular

Send **“Why does the sky look blue?”** on Wi-Fi. Watch the reply appear in pieces. Turn Wi-Fi off, wait for cellular service and send another prompt. Each question starts a new conversation. Tap **Stop** to interrupt generation.

The app notifies Tailcat when the network changes. If a stream breaks before Ollama's final `done: true` event, the app keeps the partial text and marks the reply incomplete. It never automatically resends your question. A simulator can exercise the UI, but use a physical iPhone for the cellular test.

When you're done, press **Control-C** in the service terminal. This is a one-phone, one-session example: the certificates last one day. Repeat pairing after restarting the service or quitting the app. For a persistent app, [keep the device identity in Keychain](ios.md#pair-the-device-once) and refresh the invitation after each Node.js server restart.

## What crosses the network?

- **On the phone:** `TailcatClient.connect` opens the session. `client.forward(port: 4433)` assigns a temporary port on the phone's `127.0.0.1`. The Swift app keeps the tunnel alive while it reads the HTTPS response.
- **Between devices:** Tailcat uses a relay for setup and tries a direct UDP path. Encrypted traffic can stay on the relay when either network blocks a direct connection. This is not a relay-free setup. See [connecting behind NAT](nat.md).
- **On the Mac:** `server.listen(4433)` is a Tailcat virtual port, not a macOS listening socket. Node accepts only `POST /chat`, with up to 8 KiB of prompt text, and streams [Ollama's chat response](https://docs.ollama.com/api/chat) back as newline-delimited JSON. Only Node talks to `127.0.0.1:11434` on the Mac.

**Why mutual TLS too?** Another process on the phone could connect to the forwarded port. The service checks the app's client certificate, and the app verifies the Mac's certificate against the paired authority and the service name `ollama.internal`, not `127.0.0.1`. That name is for certificate verification; it doesn't need a DNS record.

## If the reply doesn't arrive

- **Pairing failed:** check the password and that you used this run's file and public key. For `.unapprovedRelay`, follow the [Swift-compatible invitation setup](guide.md#how-do-i-pair-a-nodejs-or-bun-server-with-a-swift-client). Don't disable TLS checks.
- **Can't reach the Mac:** check that the Mac is awake and both processes are running. Confirm the iPhone has cellular data enabled for the app. Don't expose port `11434` to fix connectivity.
- **Model unavailable:** run `ollama list` on the Mac. Check the exact model tag in `chat.mjs` and the loopback address in step 1.
