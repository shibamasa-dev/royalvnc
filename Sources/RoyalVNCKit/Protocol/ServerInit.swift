#if canImport(FoundationEssentials)
import FoundationEssentials
#else
import Foundation
#endif

extension VNCProtocol {
	struct ServerInit {
		let framebufferWidth: UInt16
		let framebufferHeight: UInt16

		let pixelFormat: PixelFormat

		let name: String
	}
}

extension VNCProtocol.ServerInit {
	static func receive(connection: NetworkConnectionReading,
						isTightSecurityEnabled: Bool,
						usesAppleScreenSharingProtocol: Bool) async throws -> Self {
		guard !isTightSecurityEnabled else {
			// TODO: When Tight Security is enabled there are addtional fields
			// See https://github.com/rfbproto/rfbproto/blob/master/rfbproto.rst#serverinit
			throw VNCError.protocol(.notImplemented(feature: "Tight Security"))
		}

		let frameBufferWidth = try await connection.readUInt16()
		let frameBufferHeight = try await connection.readUInt16()

		let pixelFormat = try await VNCProtocol.PixelFormat.receive(connection: connection)

		let name: String

		if usesAppleScreenSharingProtocol {
			// In 003.889 the name field starts with Apple's own fields (flags and a command bitmap),
			// which contain zero bytes; the desktop name follows the last zero byte.
			let length = try await connection.readUInt32()
			let bytes = length > 0 ? [UInt8](try await connection.read(length: .init(length))) : []
			let nameStart = bytes.lastIndex(of: 0).map { $0 + 1 } ?? 0

			name = String(decoding: bytes[nameStart...], as: UTF8.self)
		} else {
			name = try await connection.readString(encoding: .utf8)
		}

		return .init(framebufferWidth: frameBufferWidth,
					 framebufferHeight: frameBufferHeight,
					 pixelFormat: pixelFormat,
					 name: name)
	}
}
