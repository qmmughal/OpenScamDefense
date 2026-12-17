// Explicit iOS Share Extension template forwarding only user-selected text/URL/image into OpenScamDefense.
// Zero background SMS, Contacts, or CallKit scraping.
import Foundation

public struct SharedScamCheckItem: Codable {
    public let kind: String
    public let text: String
    public let explicitUserShare: Bool
}
