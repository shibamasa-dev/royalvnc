#if canImport(FoundationEssentials)
import FoundationEssentials
#else
import Foundation
#endif

extension VNCProtocol {
	/// Client messages of macOS Screen Sharing's own protocol (version 003.889), sent in the
	/// cleartext prelude before SetPixelFormat. Without them the server reports one display only
	/// and keeps the pointer on the main display.
	enum AppleScreenSharing {
		/// ClientInit for 003.889 (shared session, Apple viewer).
		static let clientInit: UInt8 = 0xC1

		/// ViewerInfo (0x21): version 1, viewer app 0, version numbers and a 32-byte capability
		/// bitmap, the values the native viewer sends.
		static var viewerInfo: Data {
			var body = Data([0x00, 0x01])

			for value: UInt32 in [2, 6, 1, 0, 15, 0, 0] {
				body.append(value, bigEndian: true)
			}

			var capabilities = [UInt8](repeating: 0, count: 32)
			capabilities[0] = 0xb0
			capabilities[2] = 0x0c
			capabilities[3] = 0x03
			capabilities[4] = 0x90
			capabilities[10] = 0x40
			body.append(contentsOf: capabilities)

			var data = Data([0x21, 0x00])
			data.append(UInt16(body.count), bigEndian: true)
			data.append(body)

			return data
		}

		/// SetMode (0x0a) 1 = control, not observe.
		static let setModeControl = Data([0x0a, 0x00, 0x00, 0x01])

		/// SetDisplay (0x0d) with "all displays": the framebuffer is the bounding box of every display
		/// and pointer positions are framebuffer pixels.
		static let setDisplayAll = Data([0x0d, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])

		/// AutoFrameBufferUpdate (0x09): version 1, all screens, the whole framebuffer.
		static func autoFramebufferUpdate(width: UInt16, height: UInt16) -> Data {
			var data = Data([0x09, 0x00, 0x00, 0x01, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00])
			data.append(width, bigEndian: true)
			data.append(height, bigEndian: true)

			return data
		}

		/// MiscStatus (0x14) from the server: one padding byte, u16 length, body. Read and dropped.
		static let miscStatusMessageType: UInt8 = 0x14
	}
}
