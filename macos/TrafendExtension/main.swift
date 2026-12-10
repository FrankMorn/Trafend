// Entry point of the system extension. UNVERIFIED: never built (see README).
import Foundation
import NetworkExtension

autoreleasepool {
    NEProvider.startSystemExtensionMode()
    CoreHost.shared.start()
}
dispatchMain()
