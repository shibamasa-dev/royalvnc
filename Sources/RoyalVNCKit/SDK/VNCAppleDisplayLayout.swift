#if canImport(FoundationEssentials)
import FoundationEssentials
#else
import Foundation
#endif

/// The display arrangement that macOS Screen Sharing reports in pseudo-encoding 1105 (0x451).
///
/// The server sends it only after the client answered protocol version 003.889, sent the Apple
/// prelude and listed both 1101 and 1105 in SetEncodings.
///
/// Body layout, big-endian, read after the u16 payload length:
/// - u16 version (5)
/// - u16 width, u16 height: bounding box of all displays in points
/// - u16 width, u16 height: bounding box of all displays in framebuffer pixels
/// - u32 current display ID (0xffffffff = none)
/// - u32 flags
/// - u16 number of displays
/// - per display, 56 bytes: f64 scale, f64 scale factor, u32 display ID,
///   bounds in points (int16 top, left, bottom, right; origin at the main display's top-left),
///   bounds in framebuffer pixels (int16 top, left, bottom, right), u32 flags (bit 0 = main display),
///   16 bytes of pixel format
///
/// The bounds are edges, not origin and size, and they are signed: displays left of or above the
/// main display have negative point coordinates.
public struct VNCAppleDisplayLayout: Equatable, Sendable {
	/// Edges of a rectangle as macOS sends them.
	public struct Bounds: Equatable, Sendable {
		public let top: Int16
		public let left: Int16
		public let bottom: Int16
		public let right: Int16

		public init(top: Int16, left: Int16, bottom: Int16, right: Int16) {
			self.top = top
			self.left = left
			self.bottom = bottom
			self.right = right
		}

		public var width: Int { Int(right) - Int(left) }
		public var height: Int { Int(bottom) - Int(top) }
	}

	public struct Display: Equatable, Sendable {
		public let id: UInt32
		public let scale: Double
		public let scaleFactor: Double
		/// Position in the macOS display arrangement, in points.
		public let pointBounds: Bounds
		/// Where the display is inside the framebuffer, in pixels.
		public let framebufferBounds: Bounds
		public let flags: UInt32

		public var isMain: Bool { flags & 1 != 0 }
	}

	public let version: UInt16
	public let pointWidth: UInt16
	public let pointHeight: UInt16
	public let pixelWidth: UInt16
	public let pixelHeight: UInt16
	public let currentDisplayID: UInt32
	public let flags: UInt32
	public let displays: [Display]
}

extension VNCAppleDisplayLayout {
	static let headerLength = 20
	static let displayRecordLength = 56

	/// Parses the payload that follows the u16 length. Returns nil when the payload is shorter than
	/// its display count says. Trailing bytes are ignored.
	init?(body: Data) {
		let bytes = [UInt8](body)

		guard bytes.count >= Self.headerLength else {
			return nil
		}

		func u16(_ offset: Int) -> UInt16 {
			UInt16(bytes[offset]) << 8 | UInt16(bytes[offset + 1])
		}

		func i16(_ offset: Int) -> Int16 {
			Int16(bitPattern: u16(offset))
		}

		func u32(_ offset: Int) -> UInt32 {
			UInt32(u16(offset)) << 16 | UInt32(u16(offset + 2))
		}

		func f64(_ offset: Int) -> Double {
			Double(bitPattern: UInt64(u32(offset)) << 32 | UInt64(u32(offset + 4)))
		}

		func bounds(_ offset: Int) -> Bounds {
			.init(top: i16(offset), left: i16(offset + 2), bottom: i16(offset + 4), right: i16(offset + 6))
		}

		let count = Int(u16(18))

		guard bytes.count >= Self.headerLength + count * Self.displayRecordLength else {
			return nil
		}

		var displays = [Display]()

		for index in 0..<count {
			let offset = Self.headerLength + index * Self.displayRecordLength

			displays.append(.init(id: u32(offset + 16),
								  scale: f64(offset),
								  scaleFactor: f64(offset + 8),
								  pointBounds: bounds(offset + 20),
								  framebufferBounds: bounds(offset + 28),
								  flags: u32(offset + 36)))
		}

		self.init(version: u16(0),
				  pointWidth: u16(2),
				  pointHeight: u16(4),
				  pixelWidth: u16(6),
				  pixelHeight: u16(8),
				  currentDisplayID: u32(10),
				  flags: u32(14),
				  displays: displays)
	}
}

/// Adopt this in the object set as `VNCConnection.delegate` to receive the display arrangement of
/// a macOS Screen Sharing server. Called on the connection's receive queue.
public protocol VNCAppleDisplayLayoutDelegate: AnyObject {
	func connection(_ connection: VNCConnection,
					didReceiveAppleDisplayLayout layout: VNCAppleDisplayLayout)
}
