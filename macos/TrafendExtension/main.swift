// Entry point of the system extension. Both providers (filter and DNS
// proxy) run in this one process and share the Go core.
import Foundation
import NetworkExtension

autoreleasepool {
    NEProvider.startSystemExtensionMode()
    CoreHost.shared.start()
}
dispatchMain()
