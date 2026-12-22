#if canImport(FoundationEssentials)
import FoundationEssentials
#else
import Foundation
#endif

import Dispatch

/// The bytes of one connection, supplied from outside RoyalVNCKit: for example TCP with an encryption
/// layer on top. Pass it to `VNCConnection(settings:transport:)`; the connection then reads and writes
/// every RFB message through it instead of opening its own TCP connection, and hands it the parts of
/// macOS Screen Sharing's protocol (003.889) that RoyalVNCKit does not handle itself.
///
/// A connection created without a transport calls none of this.
public protocol VNCTransport: AnyObject {
	/// True while bytes can be read and written.
	var isReady: Bool { get }

	/// Starts connecting and reports each status change. `ready` starts the RFB handshake, so report it
	/// once per connection.
	func start(queue: DispatchQueue,
			   statusUpdateHandler: @escaping (VNCTransportStatus) -> Void)

	/// Closes the connection.
	func cancel()

	/// Returns at least `minimumLength` and at most `maximumLength` bytes. The connection asks only for
	/// bytes of the message it is reading, never beyond it, and awaits each read before the next one,
	/// so the transport may change how it reads between two messages (after a rekey, say).
	func read(minimumLength: Int,
			  maximumLength: Int) async throws -> Data

	func write(data: Data) async throws

	/// macOS Screen Sharing only: called after ServerInit, before the connection sends anything more.
	///
	/// Return true after sending `setup.setPixelFormat` and `setup.setEncodings` yourself, together with
	/// anything else and in any order; the connection then sends none of the messages it would send
	/// here (ViewerInfo, SetMode, SetDisplay, SetPixelFormat, SetEncodings, AutoFrameBufferUpdate).
	/// Return false to have the connection send them as it does without a transport. Returns false
	/// unless implemented.
	func sendAppleScreenSharingSetup(_ setup: VNCAppleScreenSharingSetup) async throws -> Bool

	/// Called with the header of a FramebufferUpdate rectangle whose encoding RoyalVNCKit does not know.
	/// Meant for rectangles that carry no pixels (keys, metadata): the framebuffer is not changed, so a
	/// rectangle that does carry pixels leaves the old ones in place.
	///
	/// Read the rectangle's body from this transport and return true to go on with the next rectangle.
	/// Return false to fail the connection with an unsupported-encoding error, as without a transport.
	/// Returns false unless implemented.
	func receiveUnknownRectangle(_ header: VNCRectangleHeader) async throws -> Bool

	/// Called with the header of every FramebufferUpdate rectangle that carries pixels, before it is decoded.
	///
	/// Returns the point of the framebuffer the rectangle's coordinates count from. macOS Screen Sharing sends
	/// a single display (SetDisplay without "combine") from (0, 0); a transport that selected one returns the
	/// display's place in the framebuffer. The source of a CopyRect counts from the same point. A rectangle that
	/// does not fit in the framebuffer there is read, but neither drawn nor reported as an update. Returns (0, 0) unless implemented.
	func origin(of header: VNCRectangleHeader) -> VNCPoint

	/// Called after the type byte of a server message RoyalVNCKit does not know.
	///
	/// Read the rest of the message from this transport and return true to go on with the next message.
	/// Return false to fail the connection with an unsupported-message error, as without a transport.
	/// Returns false unless implemented.
	func receiveUnknownMessage(type: UInt8) async throws -> Bool
}

public extension VNCTransport {
	func sendAppleScreenSharingSetup(_ setup: VNCAppleScreenSharingSetup) async throws -> Bool { false }

	func receiveUnknownRectangle(_ header: VNCRectangleHeader) async throws -> Bool { false }

	func origin(of header: VNCRectangleHeader) -> VNCPoint { .zero }

	func receiveUnknownMessage(type: UInt8) async throws -> Bool { false }
}

public enum VNCTransportStatus {
	case preparing
	case ready
	case failed(_ error: Error)
	case cancelled
}

/// What the connection would send after ServerInit, handed to `VNCTransport.sendAppleScreenSharingSetup`.
public struct VNCAppleScreenSharingSetup {
	/// MD5 of the Diffie-Hellman shared secret (16 bytes) when the server authenticated with
	/// Apple Remote Desktop authentication (type 30); nil after any other authentication.
	public let sessionKey: Data?

	/// The framebuffer size from ServerInit.
	public let framebufferWidth: UInt16
	public let framebufferHeight: UInt16

	/// SetPixelFormat and SetEncodings as the connection would send them (RFC 6143 7.5.1 and 7.5.2).
	public let setPixelFormat: Data
	public let setEncodings: Data
}

/// The header of a FramebufferUpdate rectangle (RFC 6143 7.6.1).
public struct VNCRectangleHeader: Equatable {
	public let x: UInt16
	public let y: UInt16
	public let width: UInt16
	public let height: UInt16
	public let encodingType: Int32

	init(_ rectangle: VNCProtocol.Rectangle) {
		x = rectangle.xPosition
		y = rectangle.yPosition
		width = rectangle.width
		height = rectangle.height
		encodingType = rectangle.encodingType
	}
}

/// A `VNCTransport` as the connection's `NetworkConnection`.
final class TransportNetworkConnection: NetworkConnection {
	let transport: VNCTransport

	// The transport reports on its queue while `beginDisconnecting` clears the handler from any thread.
	private let lock = NSLock()
	private var _status = NetworkConnectionStatus.setup
	private var statusUpdateHandler: NetworkConnectionStatusUpdateHandler?

	init(transport: VNCTransport) {
		self.transport = transport
	}

	var status: NetworkConnectionStatus {
		lock.withLock { _status }
	}

	var isReady: Bool {
		transport.isReady
	}

	func setStatusUpdateHandler(_ statusUpdateHandler: NetworkConnectionStatusUpdateHandler?) {
		lock.withLock { self.statusUpdateHandler = statusUpdateHandler }
	}

	func start(queue: DispatchQueue) {
		transport.start(queue: queue) { [weak self] transportStatus in
			guard let self else { return }

			let status: NetworkConnectionStatus

			switch transportStatus {
				case .preparing: status = .preparing
				case .ready: status = .ready
				case .failed(let error): status = .failed(error)
				case .cancelled: status = .cancelled
			}

			let statusUpdateHandler = self.lock.withLock {
				self._status = status

				return self.statusUpdateHandler
			}

			statusUpdateHandler?(status)
		}
	}

	func cancel() {
		transport.cancel()
	}

	func read(minimumLength: Int,
			  maximumLength: Int) async throws -> Data {
		let data = try await transport.read(minimumLength: minimumLength,
											maximumLength: maximumLength)

		// The same checks as NWConnection's read: the protocol code reads exactly what it asked for.
		guard !data.isEmpty else { throw VNCError.connection(.closed) }

		guard data.count >= minimumLength,
			  data.count <= maximumLength else {
			throw VNCError.protocol(.invalidData)
		}

		// The protocol code indexes from 0; a transport may return a slice of its buffer.
		return data.startIndex == 0 ? data : Data(data)
	}

	func write(data: Data) async throws {
		try await transport.write(data: data)
	}
}
