import Foundation

// #279 — Logging redaction utilities for the Ethos-Protocol iOS app.
//
// Ensures that sensitive request/response headers and body fields are never
// written to os_log, print, NSLog, or any other diagnostic channel, consistent
// with shared/api-contract.md §Logging Redaction Policy (#111).
//
// Sensitive headers: Authorization, X-Nonce, X-Timestamp
// Sensitive body fields: token, credential_id, public_key, client_data_json,
//                        signature, secret, otp, password, authorization,
//                        provisioning_uri

enum LogRedactionUtils {

    private static let sensitiveHeaders: Set<String> = [
        "Authorization", "X-Nonce", "X-Timestamp"
    ]

    private static let sensitiveBodyFields: Set<String> = [
        "token", "credential_id", "public_key", "client_data_json",
        "signature", "secret", "otp", "password", "authorization",
        "provisioning_uri"
    ]

    /// Redacts sensitive data from a log message string.
    static func redactSensitiveData(_ message: String) -> String {
        var result = message
        for field in sensitiveBodyFields {
            let pattern = "\"\(field)\"\\s*:\\s*\"[^\"]*\""
            result = result.replacingOccurrences(
                of: pattern,
                with: "\"\(field)\":\"[REDACTED]\"",
                options: .regularExpression
            )
            let pattern2 = "\"\(field)\"\\s*:\\s*\\d+"
            result = result.replacingOccurrences(
                of: pattern2,
                with: "\"\(field)\":[REDACTED]",
                options: .regularExpression
            )
        }
        for header in sensitiveHeaders {
            let pattern = "\(header)\\s*:\\s*[^\\r\\n]+"
            result = result.replacingOccurrences(
                of: pattern,
                with: "\(header): [REDACTED]",
                options: [.regularExpression, .caseInsensitive]
            )
        }
        return result
    }
}
