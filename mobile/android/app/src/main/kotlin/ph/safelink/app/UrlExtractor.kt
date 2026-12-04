package ph.safelink.app

/**
 * URL extraction and a minimal offline heuristic check.
 *
 * This exists for the case where the Flutter engine is not running: a
 * notification arrives while the app process is dead, and the user still
 * deserves a warning. It is intentionally a *subset* of the Dart engine's
 * logic — enough to catch the obvious brand-squat pattern, not a second
 * implementation to keep in sync.
 *
 * When the Dart engine is available (the normal case), it is authoritative and
 * this is never consulted.
 */
object UrlExtractor {

    /**
     * Matches http(s) URLs and bare domains with a path.
     *
     * Deliberately conservative: a false positive here produces a scary
     * notification, so it requires either an explicit scheme or a domain with a
     * recognisable TLD.
     */
    private val URL_REGEX = Regex(
        """(?i)\b(?:https?://|www\.)[^\s<>"'`]+|(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}(?:/[^\s<>"'`]*)?""",
    )

    private val TRAILING_JUNK = Regex("""[.,;:!?)\]}"']+$""")

    fun extract(text: String): List<String> {
        if (text.isBlank()) return emptyList()
        val found = LinkedHashSet<String>()
        URL_REGEX.findAll(text).forEach { match ->
            val cleaned = match.value.replace(TRAILING_JUNK, "").trim()
            if (cleaned.isNotEmpty() && cleaned.length <= 2048) {
                found.add(cleaned)
            }
        }
        return found.toList()
    }
}

/** A verdict from the fallback path. */
data class QuickVerdict(val verdict: String, val reason: String, val url: String)

object LocalHeuristics {

    /** Brands that smishing campaigns impersonate in the Philippines. */
    private val BRANDS = listOf(
        "gcash", "g-cash", "maya", "paymaya", "bdo", "bpi", "unionbank",
        "landbank", "metrobank", "sss", "philhealth", "pagibig", "lto", "bir",
        "jnt", "j&t", "lbc", "philpost", "ninjavan", "grab", "lazada",
        "shopee", "globe", "smart", "pldt", "dito",
    )

    /** Verified official domains. Exact or subdomain match. */
    private val OFFICIAL = listOf(
        "gcash.com", "maya.ph", "bdo.com.ph", "bpi.com.ph", "unionbankph.com",
        "landbank.com", "metrobank.com.ph", "sss.gov.ph", "philhealth.gov.ph",
        "pagibigfund.gov.ph", "lto.gov.ph", "bir.gov.ph", "gov.ph",
        "jtexpress.ph", "lbcx.ph", "phlpost.gov.ph", "ninjavan.co",
        "grab.com", "lazada.com.ph", "shopee.ph", "globe.com.ph",
        "smart.com.ph", "pldthome.com", "dito.ph",
    )

    private val BAD_TLDS = setOf(
        "xyz", "top", "click", "icu", "vip", "online", "site", "shop", "live",
        "buzz", "monster", "cyou", "sbs", "cfd", "lol", "tk", "ml", "ga", "cf",
        "gq", "pw", "cc", "ws", "su", "zip", "mov",
    )

    /**
     * Returns a warning only for a clear-cut case: a brand name on a domain the
     * brand does not own, or a brand on a known-bad TLD. Anything ambiguous
     * returns null so the app can do the real check later.
     */
    fun quickVerdict(urls: List<String>): QuickVerdict? {
        for (raw in urls) {
            val url = if (raw.contains("://")) raw else "https://$raw"
            val host = try {
                java.net.URI(url).host?.lowercase() ?: continue
            } catch (e: Exception) {
                continue
            }

            if (isOfficial(host)) continue

            val tld = host.substringAfterLast('.', "")
            val hostNoTld = host.removeSuffix(".$tld")

            val brand = BRANDS.firstOrNull { token ->
                hostNoTld.contains(token.replace("-", "")) ||
                    hostNoTld.replace("-", "").contains(token.replace("-", ""))
            }

            if (brand != null) {
                return QuickVerdict(
                    verdict = "DANGEROUS",
                    reason = "This link imitates $brand but is not its official site.",
                    url = url,
                )
            }

            if (tld in BAD_TLDS) {
                return QuickVerdict(
                    verdict = "SUSPICIOUS",
                    reason = "This link uses a domain ending often used for scams.",
                    url = url,
                )
            }
        }
        return null
    }

    private fun isOfficial(host: String): Boolean =
        OFFICIAL.any { host == it || host.endsWith(".$it") }
}
