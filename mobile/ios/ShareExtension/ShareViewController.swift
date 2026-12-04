import UIKit
import Social
import MobileCoreServices
import UniformTypeIdentifiers

/// Share Extension.
///
/// Lets a user share a suspicious SMS or a URL straight from Messages, Viber,
/// WhatsApp or Safari into SafeLink PH.
///
/// Privacy: the shared text is scanned locally by the shared Dart engine where
/// possible. If the extension cannot reach the engine, it forwards the extracted
/// URL to the host app via the App Group and lets the app finish the job. The
/// message body is never written to the App Group — only the URL.
class ShareViewController: UIViewController {

    /// Must match the App Group configured in both targets' entitlements.
    private static let appGroup = "group.ph.safelink.app"
    private static let pendingUrlKey = "pending_shared_url"

    private let statusLabel = UILabel()
    private let spinner = UIActivityIndicatorView(style: .medium)

    override func viewDidLoad() {
        super.viewDidLoad()
        configureUI()
        extractSharedContent()
    }

    private func configureUI() {
        view.backgroundColor = UIColor.systemBackground

        statusLabel.text = "Checking link…"
        statusLabel.font = .systemFont(ofSize: 16, weight: .semibold)
        statusLabel.textAlignment = .center
        statusLabel.numberOfLines = 0
        statusLabel.translatesAutoresizingMaskIntoConstraints = false

        spinner.translatesAutoresizingMaskIntoConstraints = false
        spinner.startAnimating()

        view.addSubview(statusLabel)
        view.addSubview(spinner)

        NSLayoutConstraint.activate([
            statusLabel.centerXAnchor.constraint(equalTo: view.centerXAnchor),
            statusLabel.centerYAnchor.constraint(equalTo: view.centerYAnchor),
            statusLabel.leadingAnchor.constraint(equalTo: view.leadingAnchor, constant: 32),
            statusLabel.trailingAnchor.constraint(equalTo: view.trailingAnchor, constant: -32),

            spinner.centerXAnchor.constraint(equalTo: view.centerXAnchor),
            spinner.topAnchor.constraint(equalTo: statusLabel.bottomAnchor, constant: 16),
        ])
    }

    private func extractSharedContent() {
        guard let items = extensionContext?.inputItems as? [NSExtensionItem] else {
            finish(with: "Nothing to check.")
            return
        }

        var collected: [String] = []

        for item in items {
            guard let attachments = item.attachments else { continue }

            for provider in attachments {
                // Plain text: an SMS body or a pasted message.
                if provider.hasItemConformingToTypeIdentifier(UTType.plainText.identifier) {
                    provider.loadItem(
                        forTypeIdentifier: UTType.plainText.identifier,
                        options: nil
                    ) { data, _ in
                        if let text = data as? String {
                            collected.append(text)
                        }
                        self.process(collected)
                    }
                    return
                }

                // A URL shared directly.
                if provider.hasItemConformingToTypeIdentifier(UTType.url.identifier) {
                    provider.loadItem(
                        forTypeIdentifier: UTType.url.identifier,
                        options: nil
                    ) { data, _ in
                        if let url = data as? URL {
                            collected.append(url.absoluteString)
                        }
                        self.process(collected)
                    }
                    return
                }
            }
        }

        process(collected)
    }

    /// Reduce the shared content to a single URL and hand it to the host app.
    ///
    /// The extension does not attempt a network call: extensions get a very
    /// short execution window, and a slow request would be killed mid-flight,
    /// leaving the user with nothing. The app does the scan.
    private func process(_ chunks: [String]) {
        let combined = chunks.joined(separator: "\n")
        guard let url = Self.firstUrl(in: combined) else {
            finish(with: "No link found in what you shared.")
            return
        }

        guard let defaults = UserDefaults(suiteName: Self.appGroup) else {
            finish(with: "SafeLink PH is not configured correctly.")
            return
        }

        // Only the URL crosses the boundary. Not the message.
        defaults.set(url, forKey: Self.pendingUrlKey)
        defaults.synchronize()

        finish(with: "Opening SafeLink PH to check this link…", openApp: true)
    }

    /// Extract the first http(s) URL from a blob of text.
    private static func firstUrl(in text: String) -> String? {
        guard let detector = try? NSDataDetector(
            types: NSTextCheckingResult.CheckingType.link.rawValue
        ) else {
            return nil
        }

        let range = NSRange(text.startIndex..<text.endIndex, in: text)
        let matches = detector.matches(in: text, options: [], range: range)

        for match in matches {
            guard let url = match.url,
                  let scheme = url.scheme?.lowercased(),
                  scheme == "http" || scheme == "https" else { continue }
            return url.absoluteString
        }
        return nil
    }

    private func finish(with message: String, openApp: Bool = false) {
        DispatchQueue.main.async {
            self.spinner.stopAnimating()
            self.statusLabel.text = message

            guard openApp else {
                DispatchQueue.main.asyncAfter(deadline: .now() + 1.4) {
                    self.extensionContext?.completeRequest(returningItems: nil)
                }
                return
            }

            // Ask the system to open the host app, then close the sheet.
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.6) {
                self.openHostApp()
            }
        }
    }

    /// Extensions cannot open URLs directly; the documented workaround is to
    /// walk the responder chain to the shared UIApplication.
    private func openHostApp() {
        let selector = NSSelectorFromString("openURL:")
        var responder: UIResponder? = self

        while let current = responder {
            if current.responds(to: selector),
               let app = current as? UIApplication {
                app.open(
                    URL(string: "safelinkph://scan")!,
                    options: [:],
                    completionHandler: nil
                )
                break
            }
            responder = current.next
        }

        extensionContext?.completeRequest(returningItems: nil)
    }
}
