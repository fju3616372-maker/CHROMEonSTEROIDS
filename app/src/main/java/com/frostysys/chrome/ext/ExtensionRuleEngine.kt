package com.frostysys.chrome.ext

import android.content.Context
import android.net.Uri
import com.frostysys.chrome.data.ChromePrefs
import org.json.JSONArray
import org.json.JSONObject
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap

/**
 * Enhanced MV3 declarativeNetRequest (DNR) rule engine.
 * Parses static JSON rulesets shipped inside enabled extensions (e.g., uBlock Origin Lite,
 * AdGuard MV3, Privacy Badger) plus in-memory dynamic rules updated via
 * `chrome.declarativeNetRequest.updateDynamicRules()`.
 *
 * Supports:
 *  - `requestDomains` & `excludedRequestDomains`
 *  - `initiatorDomains` & `excludedInitiatorDomains`
 *  - `resourceTypes` & `excludedResourceTypes`
 *  - Accurate `urlFilter` wildcard/anchor compilation (`||`, `|`, `^`, `*`)
 *  - Length-guarded `regexFilter`
 *  - Safe canonical path resolution via `ExtensionStore.resolveSafeExtensionFile`
 */
object ExtensionRuleEngine {

    private const val MAX_RULE_FILES_PER_EXT = 16
    private const val MAX_RULES_PER_FILE = 12_000
    private const val MAX_REGEX_FILTER_LEN = 256

    private data class DnrRule(
        val id: Int,
        val priority: Int,
        val isAllow: Boolean,
        val urlFilterRaw: String,
        val urlFilterRegex: Regex?,
        val regexFilter: Regex?,
        val requestDomains: Set<String>,
        val excludedDomains: Set<String>,
        val initiatorDomains: Set<String>,
        val excludedInitiatorDomains: Set<String>,
        val resourceTypes: Set<String>,
        val excludedResourceTypes: Set<String>
    )

    private val dynamicRulesByExt = ConcurrentHashMap<String, MutableList<JSONObject>>()

    @Volatile
    private var loaded = false
    @Volatile
    private var cachedRules: List<DnrRule> = emptyList()
    @Volatile
    private var cachedDomains: Set<String> = emptySet()

    fun invalidate() {
        loaded = false
    }

    fun getDynamicRulesJson(extId: String): String {
        val list = dynamicRulesByExt[extId] ?: return "[]"
        val arr = JSONArray()
        synchronized(list) {
            list.forEach { arr.put(it) }
        }
        return arr.toString()
    }

    fun updateDynamicRules(extId: String, removeIdsJson: String, addRulesJson: String) {
        val list = dynamicRulesByExt.getOrPut(extId) { mutableListOf() }
        synchronized(list) {
            runCatching {
                val remArr = JSONArray(removeIdsJson)
                val removeIds = (0 until remArr.length()).map { remArr.optInt(it) }.toSet()
                if (removeIds.isNotEmpty()) {
                    list.removeAll { it.optInt("id", -1) in removeIds }
                }
            }
            runCatching {
                val addArr = JSONArray(addRulesJson)
                for (i in 0 until addArr.length()) {
                    val obj = addArr.optJSONObject(i) ?: continue
                    val id = obj.optInt("id", -1)
                    if (id >= 0) list.removeAll { it.optInt("id", -1) == id }
                    list.add(obj)
                    if (list.size > 5000) list.removeAt(0)
                }
            }
        }
        invalidate()
    }

    private fun compileUrlFilter(raw: String): Regex? {
        if (raw.isBlank() || raw.length > MAX_REGEX_FILTER_LEN) return null
        val low = raw.lowercase(Locale.US)
        val sb = StringBuilder()
        var idx = 0
        when {
            low.startsWith("||") -> {
                sb.append("^https?://([^/]+\\.)?")
                idx = 2
            }
            low.startsWith("|") -> {
                sb.append("^")
                idx = 1
            }
        }
        val endsWithAnchor = low.endsWith("|") && low.length > idx
        val endIdx = if (endsWithAnchor) low.length - 1 else low.length
        while (idx < endIdx) {
            val ch = low[idx]
            when (ch) {
                '*' -> sb.append(".*")
                '^' -> sb.append("(?:[^a-z0-9_.%-]|$)")
                '.', '?', '+', '(', ')', '[', ']', '{', '}', '\\', '$', '|' -> {
                    sb.append('\\').append(ch)
                }
                else -> sb.append(ch)
            }
            idx++
        }
        if (endsWithAnchor) sb.append("$")
        return runCatching { Regex(sb.toString()) }.getOrNull()
    }

    private fun readLowerSet(arr: JSONArray?): Set<String> {
        if (arr == null || arr.length() == 0) return emptySet()
        val out = mutableSetOf<String>()
        for (j in 0 until arr.length()) {
            arr.optString(j).trim().lowercase(Locale.US).takeIf { it.isNotBlank() }?.let { out.add(it) }
        }
        return out
    }

    private fun parseRuleObject(obj: JSONObject): DnrRule? {
        val actionType = obj.optJSONObject("action")?.optString("type").orEmpty().lowercase(Locale.US)
        if (actionType != "block" && actionType != "allow") return null
        val cond = obj.optJSONObject("condition") ?: return null
        val urlFilter = cond.optString("urlFilter").trim().lowercase(Locale.US)
        val regexFilterRaw = cond.optString("regexFilter").trim()
        val regexCompiled = if (regexFilterRaw.isNotBlank() && regexFilterRaw.length <= MAX_REGEX_FILTER_LEN) {
            val opts = if (cond.optBoolean("isUrlFilterCaseSensitive", false)) emptySet() else setOf(RegexOption.IGNORE_CASE)
            runCatching { Regex(regexFilterRaw, opts) }.getOrNull()
        } else null
        val reqDomains = readLowerSet(cond.optJSONArray("requestDomains"))
        val excDomains = readLowerSet(cond.optJSONArray("excludedRequestDomains"))
        val initDomains = readLowerSet(cond.optJSONArray("initiatorDomains"))
        val excInitDomains = readLowerSet(cond.optJSONArray("excludedInitiatorDomains"))
        val resTypes = readLowerSet(cond.optJSONArray("resourceTypes"))
        val excResTypes = readLowerSet(cond.optJSONArray("excludedResourceTypes"))

        if (urlFilter.isBlank() && regexCompiled == null && reqDomains.isEmpty() && initDomains.isEmpty() && resTypes.isEmpty()) {
            return null
        }
        val urlRegex = if (urlFilter.isNotBlank()) compileUrlFilter(urlFilter) else null
        return DnrRule(
            id = obj.optInt("id", 0),
            priority = obj.optInt("priority", 1),
            isAllow = actionType == "allow",
            urlFilterRaw = urlFilter,
            urlFilterRegex = urlRegex,
            regexFilter = regexCompiled,
            requestDomains = reqDomains,
            excludedDomains = excDomains,
            initiatorDomains = initDomains,
            excludedInitiatorDomains = excInitDomains,
            resourceTypes = resTypes,
            excludedResourceTypes = excResTypes
        )
    }

    private fun ensureLoaded(ctx: Context) {
        if (loaded) return
        synchronized(this) {
            if (loaded) return
            val rules = mutableListOf<DnrRule>()
            val blockedDomains = mutableSetOf<String>()
            val enabled = ExtensionStore.list(ctx).filter { it.enabled }
            for (ext in enabled) {
                for (rel in ext.dnrRulePaths.take(MAX_RULE_FILES_PER_EXT)) {
                    val file = ExtensionStore.resolveSafeExtensionFile(ctx, ext.id, rel) ?: continue
                    if (!file.isFile || file.length() > 16L * 1024L * 1024L) continue
                    runCatching {
                        val arr = JSONArray(file.readText(Charsets.UTF_8))
                        val limit = minOf(arr.length(), MAX_RULES_PER_FILE)
                        for (i in 0 until limit) {
                            val obj = arr.optJSONObject(i) ?: continue
                            val rule = parseRuleObject(obj) ?: continue
                            if (!rule.isAllow &&
                                rule.urlFilterRaw.isBlank() &&
                                rule.regexFilter == null &&
                                rule.requestDomains.isNotEmpty() &&
                                rule.excludedDomains.isEmpty() &&
                                rule.initiatorDomains.isEmpty() &&
                                rule.excludedInitiatorDomains.isEmpty() &&
                                rule.resourceTypes.isEmpty() &&
                                rule.excludedResourceTypes.isEmpty()
                            ) {
                                blockedDomains.addAll(rule.requestDomains)
                            } else {
                                rules.add(rule)
                            }
                        }
                    }
                }
                dynamicRulesByExt[ext.id]?.let { dynList ->
                    synchronized(dynList) {
                        for (obj in dynList) {
                            parseRuleObject(obj)?.let { rules.add(it) }
                        }
                    }
                }
            }
            rules.sortWith(compareByDescending<DnrRule> { it.priority }.thenByDescending { it.isAllow })
            cachedRules = rules
            cachedDomains = blockedDomains
            loaded = true
        }
    }

    private fun inferResourceType(url: String, isMainFrame: Boolean): String {
        if (isMainFrame) return "main_frame"
        val path = url.lowercase(Locale.US).substringBefore('?').substringBefore('#')
        return when {
            path.endsWith(".js") || path.endsWith(".mjs") -> "script"
            path.endsWith(".css") -> "stylesheet"
            path.endsWith(".png") || path.endsWith(".jpg") || path.endsWith(".jpeg") ||
                path.endsWith(".gif") || path.endsWith(".webp") || path.endsWith(".svg") ||
                path.endsWith(".ico") -> "image"
            path.endsWith(".woff2") || path.endsWith(".woff") || path.endsWith(".ttf") || path.endsWith(".otf") -> "font"
            path.endsWith(".mp4") || path.endsWith(".webm") || path.endsWith(".m3u8") ||
                path.endsWith(".mp3") || path.endsWith(".ogg") -> "media"
            path.endsWith(".json") || path.contains("/api/") || path.contains("xhr") -> "xmlhttprequest"
            else -> "other"
        }
    }

    private fun hostMatches(host: String, domain: String): Boolean =
        host == domain || host.endsWith(".$domain")

    fun shouldBlockRequest(
        ctx: Context,
        url: String,
        isMainFrame: Boolean,
        initiatorHost: String = "",
        resourceTypeHint: String = ""
    ): Boolean {
        if (isMainFrame || url.isBlank() || !ChromePrefs.isExtensionsEnabled(ctx)) return false
        ensureLoaded(ctx)
        if (cachedDomains.isEmpty() && cachedRules.isEmpty()) return false
        val low = url.lowercase(Locale.US)
        val host = runCatching { Uri.parse(low).host.orEmpty() }.getOrDefault("")
        if (host.isBlank()) return false
        val initHost = initiatorHost.trim().lowercase(Locale.US)
        val resType = resourceTypeHint.ifBlank { inferResourceType(low, isMainFrame) }.lowercase(Locale.US)

        // Pattern, priority, initiator & resourceType rules (higher priority & allow evaluated first)
        for (rule in cachedRules) {
            if (rule.excludedDomains.any { hostMatches(host, it) }) continue
            if (rule.requestDomains.isNotEmpty() && rule.requestDomains.none { hostMatches(host, it) }) continue
            if (rule.excludedInitiatorDomains.isNotEmpty() && initHost.isNotBlank() &&
                rule.excludedInitiatorDomains.any { hostMatches(initHost, it) }
            ) continue
            if (rule.initiatorDomains.isNotEmpty() &&
                (initHost.isBlank() || rule.initiatorDomains.none { hostMatches(initHost, it) })
            ) continue
            if (rule.excludedResourceTypes.isNotEmpty() && resType in rule.excludedResourceTypes) continue
            if (rule.resourceTypes.isNotEmpty() && resType !in rule.resourceTypes) continue

            val urlMatch = when {
                rule.regexFilter != null -> rule.regexFilter.containsMatchIn(url)
                rule.urlFilterRegex != null -> rule.urlFilterRegex.containsMatchIn(low)
                rule.urlFilterRaw.isNotBlank() -> low.contains(
                    rule.urlFilterRaw.removePrefix("||").removePrefix("|").replace("^", "").replace("*", "")
                )
                else -> true
            }
            if (urlMatch) {
                return !rule.isAllow
            }
        }

        // Fast O(1) domain-level suffix checks
        if (cachedDomains.isNotEmpty()) {
            var part = host
            while (part.isNotEmpty()) {
                if (part in cachedDomains) return true
                val dot = part.indexOf('.')
                part = if (dot >= 0) part.substring(dot + 1) else ""
            }
        }

        return false
    }
}
