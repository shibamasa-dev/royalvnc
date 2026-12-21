#if canImport(FoundationEssentials)
import FoundationEssentials
#else
import Foundation
#endif

extension VNCProtocol {
	/// Pseudo-encoding 1105 (0x451): the display arrangement of a macOS Screen Sharing server.
	struct AppleDisplayLayoutEncoding: VNCReceivablePseudoEncoding {
		static let type: VNCEncodingType = 1105

		let encodingType = Self.type
	}

	/// Pseudo-encoding 1101 (0x44d). macOS sends 1105 only when the client also lists 1101.
	/// The rectangle is read and dropped; 1105 carries everything this library uses.
	struct AppleDisplayInfoEncoding: VNCReceivablePseudoEncoding {
		static let type: VNCEncodingType = 1101

		let encodingType = Self.type
	}
}

extension VNCProtocol.AppleDisplayLayoutEncoding {
	func receive(_ rectangle: VNCProtocol.Rectangle,
				 framebuffer: VNCFramebuffer,
				 connection: NetworkConnectionReading,
				 logger: VNCLogger) async throws {
		let length = try await connection.readUInt16()
		let body = length > 0 ? try await connection.read(length: .init(length)) : Data()

		guard let layout = VNCAppleDisplayLayout(body: body) else {
			// The whole payload was read, so the stream stays in step; only this layout is dropped.
			logger.logDebug("Ignoring an Apple display layout of \(length) bytes that does not parse")

			return
		}

		framebuffer.updateAppleDisplayLayout(layout)
	}
}

extension VNCProtocol.AppleDisplayInfoEncoding {
	/// More displays than this is taken as a broken stream rather than read.
	static let maximumDisplayCount = 64

	func receive(_ rectangle: VNCProtocol.Rectangle,
				 framebuffer: VNCFramebuffer,
				 connection: NetworkConnectionReading,
				 logger: VNCLogger) async throws {
		// u16 width, u16 height, u16 display count, 4 bytes, then 28 bytes per display.
		// This is the length other clients use; this library has not received a 1101 rectangle from a Mac.
		_ = try await connection.readUInt16()
		_ = try await connection.readUInt16()

		let count = Int(try await connection.readUInt16())

		guard count <= Self.maximumDisplayCount else {
			throw VNCError.protocol(.frameDecode(encodingType: encodingType, underlyingError: nil))
		}

		_ = try await connection.read(length: 4 + count * 28)
	}
}
