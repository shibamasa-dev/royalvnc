import XCTest
import Dispatch
#if canImport(CryptoKit)
import CryptoKit
#endif
@testable import RoyalVNCKit

/// A connection driven through `VNCTransport` against a scripted server. The server's bytes follow
/// RFC 6143 (the handshake, ServerInit, FramebufferUpdate, the Raw encoding) and macOS Screen Sharing's
/// version string 003.889; the client's expected bytes are the RFC 6143 messages and the ClientInit
/// 0xC1 that macOS Screen Sharing's own viewer sends.
final class TransportTests: XCTestCase {
	private static let width: UInt16 = 64
	private static let height: UInt16 = 48

	func testHandsWhatFollowsServerInitToTheTransport() throws {
		let transport = ScriptedTransport(script: Self.appleHandshakeWithoutAuthentication)
		var setups = [VNCAppleScreenSharingSetup]()
		transport.setup = { setups.append($0); return true }

		let session = Session(transport: transport)
		session.waitForWrites(self) { $0.framebufferUpdateRequests >= 1 }
		session.close()

		let setup = try XCTUnwrap(setups.first)
		XCTAssertNil(setup.sessionKey)
		XCTAssertEqual([setup.framebufferWidth, setup.framebufferHeight], [Self.width, Self.height])
		XCTAssertEqual(setup.setPixelFormat.count, 20)
		XCTAssertEqual(setup.setPixelFormat.first, 0)
		XCTAssertEqual(setup.setEncodings.first, 2)

		// Nothing of the connection's own between ClientInit and the first FramebufferUpdateRequest
		// (non-incremental, the whole framebuffer).
		let clientInitAndRequest: [UInt8] = [0x01, 0xC1, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40, 0x00, 0x30]
		XCTAssertEqual(transport.written, Data("RFB 003.889\n".utf8) + clientInitAndRequest)
	}

	func testSendsItsOwnSetupWhenTheTransportDeclines() {
		let transport = ScriptedTransport(script: Self.appleHandshakeWithoutAuthentication)

		let session = Session(transport: transport)
		session.waitForWrites(self) { $0.framebufferUpdateRequests >= 1 }
		session.close()

		// ViewerInfo, SetMode, SetDisplay, SetPixelFormat, SetEncodings, AutoFrameBufferUpdate, SetDisplay,
		// then the FramebufferUpdateRequest.
		XCTAssertEqual(ClientMessages(transport.written.dropFirst(14)).types,
					   [0x21, 0x0a, 0x0d, 0x00, 0x02, 0x09, 0x0d, 0x03])
	}

#if canImport(CryptoKit)
	/// Apple Remote Desktop authentication (type 30) with a one-byte group (p = 251, g = 2) so the
	/// server's side can be computed here; the server's private key is 7, its public key 2^7 mod 251.
	func testHandsTheARDSessionKeyToTheSetup() throws {
		let prime: UInt64 = 251
		let serverPrivateKey: UInt64 = 7
		let authentication: [UInt8] = [0x01, 30, 0x00, 0x02, 0x00, 0x01, UInt8(prime), 128, 0x00, 0x00, 0x00, 0x00]
		let script = Data("RFB 003.889\n".utf8) + authentication + Self.serverInit

		let transport = ScriptedTransport(script: script)
		var setups = [VNCAppleScreenSharingSetup]()
		transport.setup = { setups.append($0); return true }

		// Version, security type 30, 128 bytes of encrypted credentials, the public key, ClientInit, then
		// the first FramebufferUpdateRequest.
		let session = Session(transport: transport)
		session.waitForWrites(self) { $0.count >= 12 + 1 + 128 + 1 + 1 + 10 }
		session.close()

		// The client's answer: security type 30, 128 bytes of encrypted credentials, its public key.
		let clientPublicKey = UInt64(transport.written[12 + 1 + 128])
		let sharedSecret = UInt8(Self.power(clientPublicKey, serverPrivateKey, modulo: prime))
		let expectedKey = Data(Insecure.MD5.hash(data: Data([sharedSecret])))

		XCTAssertEqual(try XCTUnwrap(setups.first).sessionKey, expectedKey)
	}
#endif

	func testTheTransportReadsARectangleOfAnUnknownEncoding() {
		let transport = ScriptedTransport(script: Self.appleHandshakeWithoutAuthentication)
		transport.setup = { _ in true }
		var headers = [VNCRectangleHeader]()
		transport.unknownRectangle = { header in
			headers.append(header)
			_ = try await transport.read(minimumLength: 36, maximumLength: 36)
			return true
		}

		let session = Session(transport: transport)
		session.waitForWrites(self) { $0.framebufferUpdateRequests >= 1 }

		// A 0x44f rectangle (all-zero header, 36-byte body), then a 1×1 Raw rectangle.
		var update = Data([0x00, 0x00, 0x00, 0x02])
		update += Self.rectangleHeader(width: 0, height: 0, encoding: 0x44f) + Data(repeating: 0xAB, count: 36)
		update += Self.rectangleHeader(width: 1, height: 1, encoding: 0) + Data(repeating: 0xFF, count: 4)
		transport.receive(update)

		// The update was read to its end: the next request follows.
		session.waitForWrites(self) { $0.framebufferUpdateRequests >= 2 }
		session.close()

		XCTAssertEqual(headers.map(\.encodingType), [0x44f])
		XCTAssertEqual(headers.map { [$0.x, $0.y, $0.width, $0.height] }, [[0, 0, 0, 0]])
		XCTAssertEqual(session.updatedRegions, [[0, 0, 1, 1]])
	}

	func testRectanglesCountFromTheOriginTheTransportGives() throws {
		let transport = ScriptedTransport(script: Self.appleHandshakeWithoutAuthentication)
		transport.setup = { _ in true }
		transport.origin = { header in
			header.width == 2 ? .init(x: 10, y: 20) : header.width == 3 ? .init(x: 62, y: 0) : .zero
		}

		let session = Session(transport: transport)
		session.waitForWrites(self) { $0.framebufferUpdateRequests >= 1 }

		// Raw 2×1 at (0, 0) placed at (10, 20), a CopyRect of it to (0, 4) of the same origin, Raw 1×1 at (0, 0)
		// left where it is, then Raw and RRE 3×1 that would reach past the right edge of the 64 pixels. The one
		// subrectangle of the RRE, 1×1 at its left, would fit.
		var update = Data([0x00, 0x00, 0x00, 0x05])
		update += Self.rectangleHeader(width: 2, height: 1, encoding: 0) + Data([1, 2, 3, 0, 4, 5, 6, 0])
		update += Self.rectangleHeader(y: 4, width: 2, height: 1, encoding: 1) + Data([0, 0, 0, 0])
		update += Self.rectangleHeader(width: 1, height: 1, encoding: 0) + Data([7, 8, 9, 0])
		update += Self.rectangleHeader(width: 3, height: 1, encoding: 0) + Data(repeating: 0xEE, count: 12)
		update += Self.rectangleHeader(width: 3, height: 1, encoding: 2)
			+ Data([0, 0, 0, 1]) + Data(repeating: 0xEE, count: 8) + Data([0, 0, 0, 0, 0, 1, 0, 1])
		transport.receive(update)

		session.waitForWrites(self) { $0.framebufferUpdateRequests >= 2 }
		let framebuffer = try XCTUnwrap(session.framebuffer)

		func pixels(x: Int, y: Int, count: Int) -> [UInt8] {
			let start = framebuffer.surfaceAddress.advanced(by: (y * Int(Self.width) + x) * 4)

			return [UInt8](UnsafeRawBufferPointer(start: start, count: count * 4))
		}

		XCTAssertEqual(pixels(x: 10, y: 20, count: 2), [1, 2, 3, 255, 4, 5, 6, 255])
		XCTAssertEqual(pixels(x: 10, y: 24, count: 2), [1, 2, 3, 255, 4, 5, 6, 255])
		XCTAssertEqual(pixels(x: 0, y: 0, count: 1), [7, 8, 9, 255])
		XCTAssertFalse(pixels(x: 0, y: 0, count: Int(Self.width) * Int(Self.height)).contains(0xEE))
		XCTAssertEqual(session.updatedRegions, [[10, 20, 2, 1], [10, 24, 2, 1], [0, 0, 1, 1]])
		session.close()
	}

	func testFailsOnAnUnknownEncodingWhenTheTransportDeclines() throws {
		let transport = ScriptedTransport(script: Self.appleHandshakeWithoutAuthentication)
		transport.setup = { _ in true }

		let session = Session(transport: transport)
		session.waitForWrites(self) { $0.framebufferUpdateRequests >= 1 }

		transport.receive(Data([0x00, 0x00, 0x00, 0x01]) + Self.rectangleHeader(width: 0, height: 0, encoding: 0x44f))

		let error = try XCTUnwrap(session.waitForDisconnection(self) as? VNCError)
		guard case .protocol(.unsupportedEncoding(encodingType: 0x44f)) = error else {
			return XCTFail("\(error)")
		}
	}

	func testDisconnectsWhenTheTransportReturnsNoBytes() throws {
		let transport = ScriptedTransport(script: Self.appleHandshakeWithoutAuthentication)
		transport.setup = { _ in true }

		let session = Session(transport: transport)
		session.waitForWrites(self) { $0.framebufferUpdateRequests >= 1 }

		// A transport at the end of its stream that answers the next read with empty data.
		transport.endStream()

		let error = try XCTUnwrap(session.waitForDisconnection(self) as? VNCError)
		guard case .connection(.closed) = error else {
			return XCTFail("\(error)")
		}
	}

	func testTheTransportReadsAMessageOfAnUnknownType() {
		let transport = ScriptedTransport(script: Self.appleHandshakeWithoutAuthentication)
		transport.setup = { _ in true }
		var types = [UInt8]()
		transport.unknownMessage = { type in
			types.append(type)
			_ = try await transport.read(minimumLength: 3, maximumLength: 3)
			return true
		}

		let session = Session(transport: transport)
		session.waitForWrites(self) { $0.framebufferUpdateRequests >= 1 }

		// A message of type 0x7f with three more bytes, then an empty FramebufferUpdate.
		transport.receive(Data([0x7f, 0x01, 0x02, 0x03, 0x00, 0x00, 0x00, 0x00]))

		session.waitForWrites(self) { $0.framebufferUpdateRequests >= 2 }
		session.close()

		XCTAssertEqual(types, [0x7f])
	}
}

// MARK: - Scripted server

private extension TransportTests {
	/// ServerInit: 64×48, 32 bits per pixel, depth 24, little endian, true colour 255/255/255 at
	/// shifts 16/8/0, and an empty name.
	static var serverInit: Data {
		let size: [UInt8] = [0x00, 0x40, 0x00, 0x30]
		let pixelFormat: [UInt8] = [32, 24, 0, 1, 0x00, 0xff, 0x00, 0xff, 0x00, 0xff, 16, 8, 0, 0, 0, 0]
		let emptyName: [UInt8] = [0x00, 0x00, 0x00, 0x00]

		return Data(size + pixelFormat + emptyName)
	}

	/// 003.889, one security type (None), SecurityResult OK, ServerInit.
	static var appleHandshakeWithoutAuthentication: Data {
		let securityNoneAndResultOK: [UInt8] = [0x01, 0x01, 0x00, 0x00, 0x00, 0x00]

		return Data("RFB 003.889\n".utf8) + securityNoneAndResultOK + serverInit
	}

	static func rectangleHeader(y: UInt8 = 0, width: UInt16, height: UInt16, encoding: Int32) -> Data {
		var data = Data([0x00, 0x00, 0x00, y])
		data.append(contentsOf: [UInt8(width >> 8), UInt8(width & 0xff), UInt8(height >> 8), UInt8(height & 0xff)])
		data.append(contentsOf: withUnsafeBytes(of: encoding.bigEndian, Array.init))

		return data
	}

	static func power(_ base: UInt64, _ exponent: UInt64, modulo: UInt64) -> UInt64 {
		(0..<exponent).reduce(1) { result, _ in result * base % modulo }
	}
}

/// Client messages split by their RFC 6143 / macOS Screen Sharing lengths.
private struct ClientMessages {
	let types: [UInt8]

	init(_ data: Data) {
		var bytes = [UInt8](data)[...]
		var types = [UInt8]()

		while let type = bytes.first {
			let length: Int

			switch type {
				case 0x00: length = 20
				case 0x02: length = 4 + 4 * (Int(bytes[bytes.startIndex + 2]) << 8 | Int(bytes[bytes.startIndex + 3]))
				case 0x03: length = 10
				case 0x09: length = 16
				case 0x0a: length = 4
				case 0x0d: length = 8
				case 0x21: length = 4 + (Int(bytes[bytes.startIndex + 2]) << 8 | Int(bytes[bytes.startIndex + 3]))
				default: length = bytes.count
			}

			types.append(type)
			bytes = bytes.dropFirst(length)
		}

		self.types = types
	}
}

private extension Data {
	var framebufferUpdateRequests: Int {
		ClientMessages(dropFirst(14)).types.filter { $0 == 0x03 }.count
	}
}

/// Serves `script` and then whatever `receive` adds; a read past the end waits for more or for `cancel`.
private final class ScriptedTransport: VNCTransport {
	var setup: ((VNCAppleScreenSharingSetup) async throws -> Bool)?
	var unknownRectangle: ((VNCRectangleHeader) async throws -> Bool)?
	var unknownMessage: ((UInt8) async throws -> Bool)?
	var origin: ((VNCRectangleHeader) -> VNCPoint)?
	var onWrite: ((Data) -> Void)?

	private let lock = NSLock()
	private var incoming: Data
	private var pendingRead: (minimumLength: Int, maximumLength: Int, continuation: CheckedContinuation<Data, Error>)?
	private var isCancelled = false
	private var isEnded = false
	private var _written = Data()

	init(script: Data) {
		incoming = script
	}

	var written: Data {
		lock.withLock { _written }
	}

	func receive(_ data: Data) {
		let resumption: (CheckedContinuation<Data, Error>, Data)? = lock.withLock {
			incoming.append(data)

			guard let pendingRead, incoming.count >= pendingRead.minimumLength else { return nil }

			self.pendingRead = nil

			return (pendingRead.continuation, take(pendingRead.maximumLength))
		}

		resumption.map { $0.0.resume(returning: $0.1) }
	}

	/// Answers the pending read, and every read that cannot be served from now on, with empty data.
	func endStream() {
		let continuation = lock.withLock {
			isEnded = true
			defer { pendingRead = nil }

			return pendingRead?.continuation
		}

		continuation?.resume(returning: Data())
	}

	var isReady: Bool {
		lock.withLock { !isCancelled }
	}

	func start(queue: DispatchQueue, statusUpdateHandler: @escaping (VNCTransportStatus) -> Void) {
		queue.async { statusUpdateHandler(.ready) }
	}

	func cancel() {
		let continuation = lock.withLock {
			isCancelled = true
			defer { pendingRead = nil }

			return pendingRead?.continuation
		}

		continuation?.resume(throwing: CancellationError())
	}

	func read(minimumLength: Int, maximumLength: Int) async throws -> Data {
		try await withCheckedThrowingContinuation { continuation in
			let data: Data? = lock.withLock {
				guard incoming.count >= minimumLength else {
					if isEnded { return Data() }

					pendingRead = (minimumLength, maximumLength, continuation)

					return nil
				}

				return take(maximumLength)
			}

			data.map { continuation.resume(returning: $0) }
		}
	}

	func write(data: Data) async throws {
		let written = lock.withLock {
			_written.append(data)

			return _written
		}

		onWrite?(written)
	}

	func sendAppleScreenSharingSetup(_ setup: VNCAppleScreenSharingSetup) async throws -> Bool {
		try await self.setup?(setup) ?? false
	}

	func receiveUnknownRectangle(_ header: VNCRectangleHeader) async throws -> Bool {
		try await unknownRectangle?(header) ?? false
	}

	func origin(of header: VNCRectangleHeader) -> VNCPoint {
		origin?(header) ?? .zero
	}

	func receiveUnknownMessage(type: UInt8) async throws -> Bool {
		try await unknownMessage?(type) ?? false
	}

	/// Call with the lock held. Returns a slice that does not start at index 0, as a transport reading
	/// out of a larger buffer would.
	private func take(_ maximumLength: Int) -> Data {
		let data = Data(incoming.prefix(maximumLength))
		incoming = Data(incoming.dropFirst(data.count))

		return (Data([0]) + data).dropFirst()
	}
}

/// A connection over a `ScriptedTransport`, with the delegate a test needs.
private final class Session: NSObject, VNCConnectionDelegate {
	private let transport: ScriptedTransport
	private let connection: VNCConnection
	private let lock = NSLock()
	private var disconnection: ((Error?) -> Void)?
	/// Set when the connection reports `disconnected` before anyone waits for it.
	private var disconnectionResult: Result<Error?, Never>?
	private var _updatedRegions = [[UInt16]]()

	/// x, y, width and height of each framebuffer update reported to the delegate.
	var updatedRegions: [[UInt16]] {
		lock.withLock { _updatedRegions }
	}

	var framebuffer: VNCFramebuffer? { connection.framebuffer }

	init(transport: ScriptedTransport) {
		self.transport = transport

		let settings = VNCConnection.Settings(isDebugLoggingEnabled: false,
											  hostname: "",
											  port: 0,
											  isShared: true,
											  isScalingEnabled: false,
											  useDisplayLink: false,
											  inputMode: .none,
											  isClipboardRedirectionEnabled: false,
											  colorDepth: .depth24Bit,
											  frameEncodings: .default)

		connection = VNCConnection(settings: settings, transport: transport)

		super.init()

		connection.delegate = self
		connection.connect()
	}

	func waitForWrites(_ testCase: XCTestCase, until condition: @escaping (Data) -> Bool) {
		let expectation = testCase.expectation(description: "writes")
		let fulfill = { (written: Data) in
			if condition(written) {
				self.transport.onWrite = nil
				expectation.fulfill()
			}
		}

		transport.onWrite = fulfill
		fulfill(transport.written)

		testCase.wait(for: [expectation], timeout: 5)
	}

	func waitForDisconnection(_ testCase: XCTestCase) -> Error? {
		let expectation = testCase.expectation(description: "disconnected")
		var error: Error?

		lock.withLock {
			if case .success(let result) = disconnectionResult {
				error = result
				expectation.fulfill()
			} else {
				disconnection = {
					error = $0
					expectation.fulfill()
				}
			}
		}

		testCase.wait(for: [expectation], timeout: 5)

		return error
	}

	func close() {
		connection.disconnect()
	}

	func connection(_ connection: VNCConnection, stateDidChange connectionState: VNCConnection.ConnectionState) {
		guard connectionState.status == .disconnected else { return }

		let disconnection = lock.withLock {
			defer { self.disconnection = nil }

			if self.disconnection == nil {
				disconnectionResult = .success(connectionState.error)
			}

			return self.disconnection
		}

		disconnection?(connectionState.error)
	}

	func connection(_ connection: VNCConnection,
					credentialFor authenticationType: VNCAuthenticationType,
					completion: @escaping (VNCCredential?) -> Void) {
		completion(VNCUsernamePasswordCredential(username: "viewer", password: ""))
	}

	func connection(_ connection: VNCConnection, didCreateFramebuffer framebuffer: VNCFramebuffer) { }

	func connection(_ connection: VNCConnection, didResizeFramebuffer framebuffer: VNCFramebuffer) { }

	func connection(_ connection: VNCConnection,
					didUpdateFramebuffer framebuffer: VNCFramebuffer,
					x: UInt16, y: UInt16,
					width: UInt16, height: UInt16) {
		lock.withLock { _updatedRegions.append([x, y, width, height]) }
	}

	func connection(_ connection: VNCConnection, didUpdateCursor cursor: VNCCursor) { }
}
