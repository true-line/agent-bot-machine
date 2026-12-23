// Machine's device signer uses the CryptoKit representation exercised by HQ's
// macOS probe. Only the admin keyd stores it, in a code-restricted item.
import CryptoKit
import Foundation
import LocalAuthentication
import Security
import Darwin

// Policy signing pins designated host keys as DER SubjectPublicKeyInfo.
// CryptoKit rejects wrong curves, malformed DER and invalid P-256 points.
@_cdecl("keyd_qualification_valid_spki")
public func keydQualificationValidSPKI(_ bytes: UnsafePointer<UInt8>?, _ count: Int) -> Int32 {
    guard let bytes, count > 0, count <= 8192 else { return 0 }
    return (try? P256.Signing.PublicKey(derRepresentation: Data(bytes: bytes, count: count))) == nil ? 0 : 1
}

private typealias DeviceKey = SecureEnclave.P256.Signing.PrivateKey

// Large signing messages are reserved for fixed host-report purposes.
// The report itself remains bounded to 1 MiB; every other purpose keeps the
// 8 KiB limit below. This check is independent of Secure Enclave availability.
func keydFixedHostReportMessage(_ op: Int32, _ message: UnsafePointer<UInt8>, _ count: Int) -> Bool {
    guard op == 2, count > 8192 else { return false }
    // v3 has no A-authorized completed-run issuer yet. Keep its large-message
    // native path closed as well as refusing it in the Rust request handler.
    for purpose in ["agent-bot/qualification-host-report/v1", "agent-bot/qualification-host-report/v2"] {
        let prefix = Array("\(purpose)\u{0}".utf8)
        if count <= 1_048_576 + prefix.count &&
            Data(bytes: message, count: prefix.count).elementsEqual(prefix) {
            return true
        }
    }
    return false
}

// Return only a reference on create, public point on inspect, or raw signature
// on sign. Each call disables authentication prompts in the service account.
@_cdecl("keyd_device_enclave")
public func keydDeviceEnclave(
    _ op: Int32, _ reference: UnsafePointer<UInt8>, _ nr: Int,
    _ message: UnsafePointer<UInt8>, _ nm: Int, _ output: UnsafeMutablePointer<UInt8>, _ cap: Int
) -> Int {
    let fixedHostReport = nm > 8192 && keydFixedHostReportMessage(op, message, nm)
    guard nr >= 0, nr <= 8192, nm >= 0, (nm <= 8192 || fixedHostReport),
          cap > 0, SecureEnclave.isAvailable else { return -1 }
    let ctx = LAContext()
    ctx.interactionNotAllowed = true
    do {
        let result: Data
        switch op {
        case 0:
            guard nr == 0, nm == 0, let access = SecAccessControlCreateWithFlags(nil,
                kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly, [.privateKeyUsage], nil)
            else { return -1 }
            let key = try DeviceKey(compactRepresentable: true, accessControl: access, authenticationContext: ctx)
            result = key.dataRepresentation
        case 1, 2:
            guard nr > 0 else { return -1 }
            let key = try DeviceKey(dataRepresentation: Data(bytes: reference, count: nr), authenticationContext: ctx)
            if op == 1 {
                result = key.publicKey.x963Representation
            } else {
                guard nm > 0 else { return -1 }
                let payload = Data(bytes: message, count: nm)
                let signature = try key.signature(for: payload)
                guard key.publicKey.isValidSignature(signature, for: payload) else { return -1 }
                result = signature.rawRepresentation
            }
        default:
            return -1
        }
        guard !result.isEmpty, result.count <= cap else { return -1 }
        result.copyBytes(to: output, count: result.count)
        return result.count
    } catch let error as NSError where op == 0 && error.domain == NSOSStatusErrorDomain
            && error.code == Int(errSecInteractionNotAllowed) {
        // A fixed bridge result for key creation. Never forward native error text.
        return -2
    } catch {
        return -1
    }
}

// Inspect the ACL on the same descriptor as the ownership and mode checks.
// Allow read-only directory grants and the standard owner-home deny-delete entry.
@_cdecl("keyd_device_safe_acl")
public func keydDeviceSafeACL(_ fd: Int32, _ directory: Int32) -> Int32 {
    guard let acl = acl_get_fd_np(fd, ACL_TYPE_EXTENDED) else {
        return errno == ENOENT ? 1 : 0
    }
    defer { acl_free(UnsafeMutableRawPointer(acl)) }
    var entry: acl_entry_t?
    var next = ACL_FIRST_ENTRY
    while acl_get_entry(acl, next.rawValue, &entry) == 0 {
        var tag = ACL_UNDEFINED_TAG
        guard let entry, acl_get_tag_type(entry, &tag) == 0 else { return 0 }
        if tag != ACL_EXTENDED_DENY {
            guard tag == ACL_EXTENDED_ALLOW, directory == 1 else { return 0 }
            var mask: acl_permset_mask_t = 0
            let reads = [ACL_LIST_DIRECTORY, ACL_SEARCH, ACL_READ_ATTRIBUTES, ACL_READ_EXTATTRIBUTES,
                         ACL_READ_SECURITY, ACL_SYNCHRONIZE].reduce(UInt64(0)) { $0 | UInt64($1.rawValue) }
            guard acl_get_permset_mask_np(entry, &mask) == 0, mask & ~reads == 0 else { return 0 }
        }
        next = ACL_NEXT_ENTRY
    }
    return errno == EINVAL ? 1 : 0
}

// Machine secret sealing (v1 step 1). Each sealed secret gets its own Secure
// Enclave P-256 key-agreement key; only its opaque CryptoKit reference leaves
// the enclave. ECDH with a one-use software key derives an AES-GCM key.
// Layout: "ABMS1" | u16 big-endian reference length | reference |
// 65-byte X9.63 ephemeral public key | AES-GCM combined box.
private let secretMagic = Array("ABMS1".utf8)
private let secretSalt = Data("agent-bot-machine/secret/v1".utf8)
private let secretPlainLimit = 65536

private func secretKey(_ enclave: SecureEnclave.P256.KeyAgreement.PrivateKey,
                       _ peer: P256.KeyAgreement.PublicKey) throws -> SymmetricKey {
    let shared = try enclave.sharedSecretFromKeyAgreement(with: peer)
    var info = Data(secretMagic)
    info.append(peer.x963Representation)
    info.append(enclave.publicKey.x963Representation)
    return shared.hkdfDerivedSymmetricKey(using: SHA256.self, salt: secretSalt,
                                          sharedInfo: info, outputByteCount: 32)
}

// op 0 seals input, op 1 opens it. Returns the output length, -1 on any
// failure, or -2 when the Secure Enclave is unavailable.
@_cdecl("keyd_enclave_secret")
public func keydEnclaveSecret(
    _ op: Int32, _ input: UnsafePointer<UInt8>, _ count: Int,
    _ output: UnsafeMutablePointer<UInt8>, _ cap: Int
) -> Int {
    guard SecureEnclave.isAvailable else { return -2 }
    guard count > 0, count <= secretPlainLimit + 8192, cap > 0 else { return -1 }
    let ctx = LAContext()
    ctx.interactionNotAllowed = true
    let data = Data(bytes: input, count: count)
    do {
        let result: Data
        switch op {
        case 0:
            guard count <= secretPlainLimit, let access = SecAccessControlCreateWithFlags(nil,
                kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly, [.privateKeyUsage], nil)
            else { return -1 }
            let enclave = try SecureEnclave.P256.KeyAgreement.PrivateKey(
                compactRepresentable: true, accessControl: access, authenticationContext: ctx)
            let ephemeral = P256.KeyAgreement.PrivateKey()
            let reference = enclave.dataRepresentation
            guard reference.count <= 0xFFFF else { return -1 }
            let key = try secretKey(enclave, ephemeral.publicKey)
            guard let box = try AES.GCM.seal(data, using: key, authenticating: Data(secretMagic)).combined
            else { return -1 }
            var out = Data(secretMagic)
            out.append(UInt8(reference.count >> 8))
            out.append(UInt8(reference.count & 0xFF))
            out.append(reference)
            out.append(ephemeral.publicKey.x963Representation)
            out.append(box)
            result = out
        case 1:
            let bytes = [UInt8](data)
            let head = secretMagic.count + 2
            guard bytes.count > head, Array(bytes[0..<secretMagic.count]) == secretMagic else { return -1 }
            let n = Int(bytes[secretMagic.count]) << 8 | Int(bytes[secretMagic.count + 1])
            guard n > 0, bytes.count > head + n + 65 else { return -1 }
            let reference = Data(bytes[head..<(head + n)])
            let peer = try P256.KeyAgreement.PublicKey(
                x963Representation: Data(bytes[(head + n)..<(head + n + 65)]))
            let enclave = try SecureEnclave.P256.KeyAgreement.PrivateKey(
                dataRepresentation: reference, authenticationContext: ctx)
            let key = try secretKey(enclave, peer)
            let box = try AES.GCM.SealedBox(combined: Data(bytes[(head + n + 65)...]))
            result = try AES.GCM.open(box, using: key, authenticating: Data(secretMagic))
        default:
            return -1
        }
        guard !result.isEmpty, result.count <= cap else { return -1 }
        result.copyBytes(to: output, count: result.count)
        return result.count
    } catch {
        return -1
    }
}

@_cdecl("keyd_device_valid_point")
public func keydDeviceValidPoint(_ bytes: UnsafePointer<UInt8>, _ count: Int) -> Int32 {
    guard count == 65, bytes.pointee == 4 else { return 0 }
    return (try? P256.Signing.PublicKey(x963Representation: Data(bytes: bytes, count: count))) == nil ? 0 : 1
}
