import Foundation
import Network
import Security
import SwiftUI
import Tailcat
import UniformTypeIdentifiers

struct ContentView: View {
    @State private var keys: (privateKey: Data, publicKey: Data)?
    @State private var mac: PairedMac?
    @State private var password = ""
    @State private var choosing = false
    @State private var prompt = ""
    @State private var question = ""
    @State private var reply = ""
    @State private var status = ""
    @State private var request: UUID?

    var body: some View {
        NavigationStack {
            Form {
                if mac != nil {
                    Section("Ask your Mac") {
                        TextField("Message", text: $prompt, axis: .vertical)
                            .lineLimit(1...5)
                        if request == nil {
                            Button("Send") {
                                question = prompt
                                prompt = ""
                                reply = ""
                                status = "Connecting…"
                                request = UUID()
                            }
                            .disabled(prompt.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                                      || prompt.utf8.count > 8192)
                        } else {
                            Button("Stop", role: .cancel) {
                                request = nil
                                status = "Stopped. Reply incomplete."
                            }
                        }
                    }
                    if !question.isEmpty {
                        Section("You") { Text(question) }
                        Section("Ollama") { Text(reply).textSelection(.enabled) }
                    }
                    Button("Forget Mac", role: .destructive) {
                        self.mac = nil
                        question = ""
                        reply = ""
                        status = ""
                    }
                    .disabled(request != nil)
                } else if let keys {
                    Section("1. Verify this key on your Mac") {
                        let key = keys.publicKey.base64EncodedString()
                        Text(key).font(.body.monospaced()).textSelection(.enabled)
                        ShareLink("Share public key", item: key)
                    }
                    Section("2. Pair with your Mac") {
                        SecureField("Export password", text: $password)
                        Button("Choose pairing file") { choosing = true }
                            .disabled(password.isEmpty)
                    }
                    .fileImporter(isPresented: $choosing, allowedContentTypes: [.json]) { result in
                        defer { password = "" }
                        do {
                            let url = try result.get()
                            guard url.startAccessingSecurityScopedResource() else { throw ChatError.pairing }
                            defer { url.stopAccessingSecurityScopedResource() }
                            let file = try FileHandle(forReadingFrom: url)
                            defer { try? file.close() }
                            guard let data = try file.read(upToCount: 131073), data.count <= 131072
                            else { throw ChatError.pairing }
                            mac = try PairedMac(data: data, phoneKey: keys.publicKey, password: password)
                            status = "Ready to send"
                        } catch {
                            status = "Pairing failed. Check the file, public key and password."
                        }
                    }
                }
                if !status.isEmpty { Text(status).foregroundStyle(.secondary) }
            }
            .navigationTitle("Ollama on my Mac")
            .task(id: request) {
                guard let id = request, let mac, let keys else { return }
                do {
                    try await mac.ask(question, key: keys.privateKey) { piece in
                        if request == id {
                            reply += piece
                            status = "Receiving…"
                        }
                    }
                    if request == id { status = "Complete" }
                } catch {
                    if request == id { status = "Reply incomplete. Check your Mac and connection." }
                }
                if request == id { request = nil }
            }
            .task {
                if keys == nil {
                    do {
                        keys = try TailcatClient.makeIdentity()
                    } catch {
                        status = "Could not create an iPhone identity."
                        return
                    }
                }
                for await _ in NWPathMonitor().dropFirst() {
                    TailcatClient.networkChanged()
                }
            }
        }
    }
}

private enum ChatError: Error { case pairing, incomplete }

private nonisolated struct Pairing: Decodable {
    let phoneKey: Data
    let invitation: String
    let authority: Data
    let p12: Data
}

private nonisolated struct Chunk: Decodable {
    struct Message: Decodable { let content: String }
    let message: Message?
    let done: Bool
    let error: String?
}

// Trust only this session's CA and service name. No system trust changes.
private nonisolated final class PairedMac: NSObject, URLSessionTaskDelegate {
    let invitation: String
    let authority: Data
    let credential: URLCredential

    init(data: Data, phoneKey: Data, password: String) throws {
        let pairing = try JSONDecoder().decode(Pairing.self, from: data)
        try TailcatClient.validate(pairing.invitation)
        let options = [kSecImportExportPassphrase as String: password] as CFDictionary
        var items: CFArray?
        guard pairing.phoneKey == phoneKey,
              SecPKCS12Import(pairing.p12 as CFData, options, &items) == errSecSuccess,
              let entries = items as? [[String: Any]],
              let identities = entries.compactMap({ $0[kSecImportItemIdentity as String] }) as? [SecIdentity],
              let identity = identities.first
        else { throw ChatError.pairing }
        invitation = pairing.invitation
        authority = pairing.authority
        credential = URLCredential(identity: identity, certificates: nil, persistence: .none)
    }

    func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge)
        async -> (URLSession.AuthChallengeDisposition, URLCredential?) {
        let space = challenge.protectionSpace
        guard space.host == "127.0.0.1", challenge.previousFailureCount == 0 else {
            return (.cancelAuthenticationChallenge, nil)
        }
        if space.authenticationMethod == NSURLAuthenticationMethodClientCertificate {
            return (.useCredential, credential)
        }
        guard space.authenticationMethod == NSURLAuthenticationMethodServerTrust,
              let trust = space.serverTrust,
              let anchor = SecCertificateCreateWithData(nil, authority as CFData),
              SecTrustSetAnchorCertificates(trust, [anchor] as CFArray) == errSecSuccess,
              SecTrustSetAnchorCertificatesOnly(trust, true) == errSecSuccess,
              SecTrustSetPolicies(trust, SecPolicyCreateSSL(true, "ollama.internal" as CFString)) == errSecSuccess,
              SecTrustSetNetworkFetchAllowed(trust, false) == errSecSuccess,
              SecTrustEvaluateWithError(trust, nil)
        else { return (.cancelAuthenticationChallenge, nil) }
        return (.useCredential, URLCredential(trust: trust))
    }

    func urlSession(_ session: URLSession, task: URLSessionTask,
                    willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest) async -> URLRequest? { nil }

    @MainActor
    func ask(_ prompt: String, key: Data, receive: (String) -> Void) async throws {
        let client = try await TailcatClient.connect(invitation: invitation, privateKey: key)
        let tunnel = try client.forward(port: 4433)
        defer { withExtendedLifetime(tunnel) {} }
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForResource = 100
        let session = URLSession(configuration: config)
        defer { session.invalidateAndCancel() }
        guard let url = URL(string: "https://127.0.0.1:\(tunnel.port)/chat") else { throw ChatError.incomplete }
        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.setValue("text/plain; charset=utf-8", forHTTPHeaderField: "Content-Type")
        request.httpBody = Data(prompt.utf8)
        let (bytes, response) = try await session.bytes(for: request, delegate: self)
        guard (response as? HTTPURLResponse)?.statusCode == 200 else { throw ChatError.incomplete }

        let decoder = JSONDecoder()
        var line = Data()
        var count = 0
        for try await byte in bytes {
            count += 1
            guard count <= 512 * 1024 else { throw ChatError.incomplete }
            if byte != 10 { line.append(byte); continue }
            try Task.checkCancellation()
            let chunk = try decoder.decode(Chunk.self, from: line)
            guard chunk.error == nil else { throw ChatError.incomplete }
            if let text = chunk.message?.content, !text.isEmpty { receive(text) }
            if chunk.done { return }
            line.removeAll(keepingCapacity: true)
        }
        throw ChatError.incomplete
    }
}
