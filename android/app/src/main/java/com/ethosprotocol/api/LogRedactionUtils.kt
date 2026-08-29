package com.ethosprotocol.api

import io.ktor.client.plugins.logging.LogLevel
import io.ktor.client.plugins.logging.Logger
import io.ktor.client.plugins.logging.Logging
import io.ktor.http.Headers
import io.ktor.http.HttpHeader

/**
 * #279 — Logging redaction utilities for the Ethos-Protocol mobile app.
 *
 * Ensures that sensitive request/response headers and body fields are never
 * written to logcat in any build, consistent with shared/api-contract.md
 * §Logging Redaction Policy (#111).
 *
 * Sensitive headers: Authorization, X-Nonce, X-Timestamp
 * Sensitive body fields: token, credential_id, public_key, client_data_json,
 *                        signature, secret, otp, password, authorization,
 *                        provisioning_uri
 */
object LogRedactionUtils {

    private val SENSITIVE_HEADERS = setOf(
        HttpHeader.Authorization,
        "X-Nonce",
        "X-Timestamp"
    )

    private val SENSITIVE_BODY_FIELDS = setOf(
        "token", "credential_id", "public_key", "client_data_json",
        "signature", "secret", "otp", "password", "authorization",
        "provisioning_uri"
    )

    /**
     * Redacts sensitive headers from a [Headers] object, replacing their values
     * with "[REDACTED]".
     */
    fun redactHeaders(headers: Headers): Map<String, String> {
        val result = mutableMapOf<String, String>()
        for (header in headers) {
            val key = header.first
            val value = if (SENSITIVE_HEADERS.any { it.equals(key, ignoreCase = true) }) {
                "[REDACTED]"
            } else {
                header.second
            }
            result[key] = value
        }
        return result
    }

    /**
     * Redacts sensitive fields from a JSON string, replacing their values
     * with "[REDACTED]".
     */
    fun redactJsonBody(body: String): String {
        var result = body
        for (field in SENSITIVE_BODY_FIELDS) {
            val pattern = "\"$field\"\\s*:\\s*\"[^\"]*\"".toRegex()
            result = result.replace(pattern, "\"$field\":\"[REDACTED]\"")
            val pattern2 = "\"$field\"\\s*:\\s*\\d+".toRegex()
            result = result.replace(pattern2, "\"$field\":[REDACTED]")
        }
        return result
    }

    /**
     * Redacts sensitive data from a log message string.
     */
    fun redactSensitiveData(message: String): String {
        var result = message
        for (field in SENSITIVE_BODY_FIELDS) {
            val pattern = "\"$field\"\\s*:\\s*\"[^\"]*\"".toRegex()
            result = result.replace(pattern, "\"$field\":\"[REDACTED]\"")
            val pattern2 = "\"$field\"\\s*:\\s*\\d+".toRegex()
            result = result.replace(pattern2, "\"$field\":[REDACTED]")
        }
        for (header in SENSITIVE_HEADERS) {
            val pattern = "$header\\s*:\\s*[^\\r\\n]+".toRegex(RegexOption.IGNORE_CASE)
            result = result.replace(pattern, "$header: [REDACTED]")
        }
        return result
    }
}
