import IdentityLookup
import Foundation

/// Message Filter Extension.
///
/// iOS gives message filter extensions a hard constraint that shapes this entire
/// file: **no network access, and a very small time budget.** The system calls
/// `classifyMessage` before the message is shown, and anything slow means the
/// message is delivered unfiltered.
///
/// So this is an offline keyword and domain filter, and nothing more. It is a
/// first line of defence for unknown senders, not a replacement for the app's
/// full engine. When it is unsure, it defers — `.filter` only when confident.
///
/// What it deliberately does NOT do:
///   * It never returns `.junk` for a message from a known sender.
///   * It never blocks a message merely for containing a link.
///   * It never blocks an official domain.
class MessageFilterExtension: ILMessageFilterExtension {

    private let classifier = OfflineMessageClassifier()

    override func handle(
        _ queryRequest: ILMessageFilterQueryRequest,
        context: ILMessageFilterExtensionContext,
        completion: @escaping (ILMessageFilterQueryResponse) -> Void
    ) {
        let response = ILMessageFilterQueryResponse()

        // Only filter senders the system does not already know.
        guard queryRequest.sender != nil else {
            response.action = .allow
            completion(response)
            return
        }

        let body = queryRequest.messageBody ?? ""
        let verdict = classifier.classify(body)

        switch verdict {
        case .allow:
            response.action = .allow
        case .filter:
            response.action = .filter
        case .junk:
            response.action = .junk
        }

        completion(response)
    }

    override func handle(
        _ classificationRequest: ILMessageClassificationRequest,
        context: ILMessageClassificationContext,
        completion: @escaping (ILMessageClassificationResponse) -> Void
    ) {
        let response = ILMessageClassificationResponse()

        response.classifications = classificationRequest.messageClassifications.map { item in
            let verdict = classifier.classify(item.messageBody ?? "")
            let classification = ILMessageClassification()

            switch verdict {
            case .allow:
                classification.classificationType = .transactional
                classification.confidence = 0.9
            case .filter:
                classification.classificationType = .promotional
                classification.confidence = 0.6
            case .junk:
                classification.classificationType = .junk
                classification.confidence = 0.95
            }

            return classification
        }

        completion(response)
    }
}

/// The offline verdict.
enum OfflineVerdict {
    case allow
    case filter
    case junk
}

/// Keyword and domain heuristics that run with no network and no Dart engine.
///
/// This mirrors the *shape* of the Dart engine's brand and urgency logic but is
/// intentionally narrower: in a message filter, a false positive hides a
/// legitimate message from the user, which is worse than a missed warning the
/// app can still catch later.
struct OfflineMessageClassifier {

    /// Verified official domains. A message linking to one of these is allowed.
    private static let officialDomains: [String] = [
        "gcash.com", "maya.ph", "bdo.com.ph", "bpi.com.ph", "unionbankph.com",
        "landbank.com", "metrobank.com.ph", "sss.gov.ph", "philhealth.gov.ph",
        "pagibigfund.gov.ph", "lto.gov.ph", "bir.gov.ph", "gov.ph",
        "jtexpress.ph", "lbcx.ph", "phlpost.gov.ph", "ninjavan.co",
        "grab.com", "lazada.com.ph", "shopee.ph", "globe.com.ph",
        "smart.com.ph", "pldthome.com", "dito.ph",
    ]

    /// Brands that smishing impersonates.
    private static let brands: [String] = [
        "gcash", "g-cash", "maya", "paymaya", "bdo", "bpi", "unionbank",
        "landbank", "metrobank", "sss", "philhealth", "pagibig", "lto", "bir",
        "jnt", "j&t", "lbc", "philpost", "ninjavan", "grab", "lazada",
        "shopee", "globe", "smart", "pldt", "dito",
    ]

    /// High-pressure phrases. Taglish included because that is what PH smishing
    /// actually uses.
    private static let urgencyPhrases: [String] = [
        "na-suspend", "nasuspend", "mag-verify", "i-verify", "nag-expire",
        "claim your reward", "claim your prize", "you have won",
        "delivery failed", "redelivery fee", "parcel is on hold",
        "account suspended", "account has been suspended",
        "verify your account", "update your details", "reactivate your account",
        "free points", "points expiring", "loan approved", "padala",
        "hindi natanggap", "i-claim", "premyo", "huling abiso",
    ]

    private static let badTlds: Set<String> = [
        "xyz", "top", "click", "icu", "vip", "online", "site", "shop", "live",
        "buzz", "monster", "cyou", "sbs", "cfd", "lol", "tk", "ml", "ga", "cf",
        "gq", "pw", "cc", "ws", "su", "zip", "mov",
    ]

    func classify(_ body: String) -> OfflineVerdict {
        let lowered = body.lowercased()
        guard !lowered.isEmpty else { return .allow }

        let urls = Self.extractUrls(from: body)

        // No link: never junk. A text with no URL is not this filter's business.
        guard !urls.isEmpty else { return .allow }

        // Any link to a verified official domain: allow, regardless of wording.
        // Legitimate bank alerts quote urgency all the time.
        if urls.contains(where: { Self.isOfficial($0) }) {
            return .allow
        }

        let hasUrgency = Self.urgencyPhrases.contains { lowered.contains($0) }
        let squattedBrand = urls.compactMap { Self.squattedBrand(in: $0) }.first
        let badTld = urls.contains { Self.hasBadTld($0) }

        // Junk requires two independent signals: a brand being impersonated AND
        // pressure language. One signal alone is too weak to hide a message.
        if squattedBrand != nil && hasUrgency {
            return .junk
        }

        if squattedBrand != nil {
            return .filter
        }

        if hasUrgency && badTld {
            return .junk
        }

        if badTld {
            return .filter
        }

        return .allow
    }

    // MARK: - Helpers

    private static func extractUrls(from text: String) -> [String] {
        guard let detector = try? NSDataDetector(
            types: NSTextCheckingResult.CheckingType.link.rawValue
        ) else { return [] }

        let range = NSRange(text.startIndex..<text.endIndex, in: text)
        return detector.matches(in: text, options: [], range: range)
            .compactMap { $0.url }
            .filter { url in
                let scheme = url.scheme?.lowercased()
                return scheme == "http" || scheme == "https"
            }
            .map { $0.absoluteString }
    }

    private static func host(of urlString: String) -> String? {
        guard let url = URL(string: urlString), let host = url.host else {
            return nil
        }
        return host.lowercased()
    }

    private static func isOfficial(_ urlString: String) -> Bool {
        guard let host = host(of: urlString) else { return false }
        return officialDomains.contains { host == $0 || host.hasSuffix(".\($0)") }
    }

    /// Returns the brand being impersonated, if the URL squats one.
    private static func squattedBrand(in urlString: String) -> String? {
        guard let host = host(of: urlString), !isOfficial(urlString) else {
            return nil
        }

        let tld = host.split(separator: ".").last.map(String.init) ?? ""
        let withoutTld = host.replacingOccurrences(of: ".\(tld)", with: "")
        let flattened = withoutTld.replacingOccurrences(of: "-", with: "")

        return brands.first { brand in
            let token = brand.replacingOccurrences(of: "-", with: "")
            return flattened.contains(token)
        }
    }

    private static func hasBadTld(_ urlString: String) -> Bool {
        guard let host = host(of: urlString) else { return false }
        let tld = host.split(separator: ".").last.map(String.init) ?? ""
        return badTlds.contains(tld)
    }
}
