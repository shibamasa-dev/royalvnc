import XCTest
@testable import RoyalVNCKit

/// The fixture is the 188-byte 1105 payload a Mac with three displays sent (captured twice, identical).
/// The expected values are that Mac's arrangement as measured separately: a 1512×982 pt built-in main
/// display at 2×, a 1920×1080 display and a 3440×1440 display, in a 6181×3404 framebuffer.
final class AppleDisplayLayoutTests: XCTestCase {
	private static let capturedBody = Data(hex: """
		000514f0097618250d4cffffffff000000040003\
		40000000000000003ff0000000000000000000010000000003d605e805a00c550d4c1825000000012020000100ff00ff00ff100800000000\
		3ff00000000000003ff000000000000000000002fbc8f3ab0000fb2b0168000005a00780000000002020000100ff00ff00ff100800000000\
		3ff00000000000003ff000000000000000000003fa60fb2b0000089b0000078005a014f0000000002020000100ff00ff00ff100800000000
		""")

	func testParsesTheCapturedLayoutOfThreeDisplays() throws {
		let layout = try XCTUnwrap(VNCAppleDisplayLayout(body: Self.capturedBody))

		XCTAssertEqual(layout.version, 5)
		XCTAssertEqual([layout.pointWidth, layout.pointHeight], [5360, 2422])
		XCTAssertEqual([layout.pixelWidth, layout.pixelHeight], [6181, 3404])
		XCTAssertEqual(layout.currentDisplayID, 0xffffffff)
		XCTAssertEqual(layout.displays.map(\.id), [1, 2, 3])
		XCTAssertEqual(layout.displays.map(\.isMain), [true, false, false])
		XCTAssertEqual(layout.displays.map(\.scale), [2, 1, 1])

		// Points, origin at the main display's top-left.
		XCTAssertEqual(layout.displays.map(\.pointBounds), [
			.init(top: 0, left: 0, bottom: 982, right: 1512),
			.init(top: -1080, left: -3157, bottom: 0, right: -1237),
			.init(top: -1440, left: -1237, bottom: 0, right: 2203)
		])

		// Framebuffer pixels.
		XCTAssertEqual(layout.displays.map(\.framebufferBounds), [
			.init(top: 1440, left: 3157, bottom: 3404, right: 6181),
			.init(top: 360, left: 0, bottom: 1440, right: 1920),
			.init(top: 0, left: 1920, bottom: 1440, right: 5360)
		])
	}

	func testRejectsAPayloadShorterThanItsDisplayCount() {
		XCTAssertNil(VNCAppleDisplayLayout(body: Self.capturedBody.prefix(20 + 2 * 56)))
	}

	func testSwapsMiddleAndRightForAppleScreenSharing() {
		let buttons: VNCProtocol.MousePointerButton = [.left, .right]

		XCTAssertEqual(buttons.swappingMiddleAndRight, [.left, .middle])
		XCTAssertEqual(VNCProtocol.MousePointerButton.middle.swappingMiddleAndRight, .right)
	}
}

private extension Data {
	init(hex: String) {
		var bytes = [UInt8]()
		var index = hex.startIndex

		while index < hex.endIndex {
			let next = hex.index(index, offsetBy: 2)
			bytes.append(UInt8(hex[index..<next], radix: 16)!)
			index = next
		}

		self.init(bytes)
	}
}
