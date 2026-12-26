// The Secure Enclave's part of enclave.rs. CryptoKit has no C interface, and
// a program needs no entitlement and no keychain for a key it keeps itself:
// `dataRepresentation` is a blob only this Mac's Enclave opens.
import CryptoKit
import Foundation
import Security

private let noEnclave = -1
private let failed = -2

/// Makes a P-256 signing key: its blob to `blob` (at most `capacity` bytes),
/// its public half (SEC1, uncompressed) to `publicKey` (65 bytes). The blob's
/// length, or a result below zero.
@_cdecl("atem_enclave_make")
public func atemEnclaveMake(
    _ blob: UnsafeMutablePointer<UInt8>, _ capacity: Int, _ publicKey: UnsafeMutablePointer<UInt8>
) -> Int {
    guard SecureEnclave.isAvailable else { return noEnclave }
    // Usable from the first login after a start on: a locked screen doesn't
    // matter.
    guard let access = SecAccessControlCreateWithFlags(
        nil, kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly, .privateKeyUsage, nil)
    else { return failed }
    guard let key = try? SecureEnclave.P256.Signing.PrivateKey(accessControl: access),
        key.dataRepresentation.count <= capacity
    else { return failed }
    let data = key.dataRepresentation
    data.copyBytes(to: blob, count: data.count)
    key.publicKey.x963Representation.copyBytes(to: publicKey, count: 65)
    return data.count
}

/// Signs the SHA-256 of `message` with the key of `blob`: `r‖s` to
/// `signature` (64 bytes). 0, or a result below zero.
@_cdecl("atem_enclave_sign")
public func atemEnclaveSign(
    _ blob: UnsafePointer<UInt8>, _ blobLength: Int,
    _ message: UnsafePointer<UInt8>, _ messageLength: Int,
    _ signature: UnsafeMutablePointer<UInt8>
) -> Int {
    guard SecureEnclave.isAvailable else { return noEnclave }
    let data = Data(bytes: blob, count: blobLength)
    guard let key = try? SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: data),
        let signed = try? key.signature(for: Data(bytes: message, count: messageLength))
    else { return failed }
    signed.rawRepresentation.copyBytes(to: signature, count: 64)
    return 0
}
