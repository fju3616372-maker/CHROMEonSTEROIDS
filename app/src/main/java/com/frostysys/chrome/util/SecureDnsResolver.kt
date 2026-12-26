package com.frostysys.chrome.util

import android.content.Context
import android.util.LruCache
import com.frostysys.chrome.data.ChromePrefs
import okhttp3.ConnectionSpec
import okhttp3.OkHttpClient
import okhttp3.Request
import org.json.JSONObject
import java.net.URLEncoder
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

data class DnsTestResult(
    val ok: Boolean,
    val resolverName: String,
    val latencyMs: Long,
    val detail: String
)

/**
 * Active DNS-over-HTTPS (DoH) resolver & domain-block checker.
 * Actually queries the user's selected DoH endpoint over modern TLS to enforce ad/tracker/malware
 * DNS blocking inside WebView request interception (via non-blocking cached lookup + async warm)
 * AND power the live "Test DNS" action in Settings.
 */
object SecureDnsResolver {

    private const val CACHE_TTL_MS = 5L * 60L * 1000L // 5 minutes

    private data class CacheEntry(val blocked: Boolean, val expiresAtMs: Long)

    private val client = OkHttpClient.Builder()
        .connectionSpecs(listOf(ConnectionSpec.MODERN_TLS))
        .connectTimeout(2500, TimeUnit.MILLISECONDS)
        .readTimeout(2500, TimeUnit.MILLISECONDS)
        .followRedirects(true)
        .build()

    private val cacheLock = Any()
    private val blockCache = object : LruCache<String, CacheEntry>(512) {}
    private var lastResolverKey: String = ""
    private val inFlightHosts = ConcurrentHashMap.newKeySet<String>()
    private val warmupPool = Executors.newFixedThreadPool(2)

    fun getActiveDohUrl(ctx: Context): String {
        val mode = ChromePrefs.getSecureDnsMode(ctx)
        if (mode.equals("Custom", ignoreCase = true)) {
            return ChromePrefs.getCustomDnsUrl(ctx).trim()
        }
        return DnsCatalog.find(mode).dohUrl
    }

    private fun jsonQueryUrl(dohUrl: String, host: String): String {
        val encoded = URLEncoder.encode(host, "UTF-8")
        return when {
            dohUrl.contains("cloudflare-dns.com", true) -> "$dohUrl?name=$encoded&type=A"
            dohUrl.contains("dns.google", true) -> "https://dns.google/resolve?name=$encoded&type=A"
            dohUrl.contains("adguard-dns.com", true) -> {
                val base = dohUrl.replace("/dns-query", "/resolve")
                "$base?name=$encoded&type=A"
            }
            dohUrl.contains("quad9.net", true) -> "https://dns.quad9.net:5053/dns-query?name=$encoded&type=A"
            else -> "$dohUrl?name=$encoded&type=A"
        }
    }

    private fun shouldFilter(ctx: Context): Pair<String, Boolean> {
        val dohUrl = getActiveDohUrl(ctx)
        if (dohUrl.isBlank() || !dohUrl.startsWith("https://", true)) return "" to false
        val opt = DnsCatalog.find(ChromePrefs.getSecureDnsMode(ctx))
        val active = opt.badge in setOf("AdBlock", "Malware", "Family", "Privacy", "Custom")
        return dohUrl to active
    }

    private fun normalizeHost(hostRaw: String): String? {
        val host = hostRaw.trim().lowercase(Locale.US).trimEnd('.')
        if (host.isBlank() || host == "localhost" || host.matches(Regex("^\\d+\\.\\d+\\.\\d+\\.\\d+$"))) return null
        return host
    }

    /**
     * Non-blocking DoH block check safe for WebView `shouldInterceptRequest`.
     * Returns immediately from the 5-minute TTL cache; on cache miss, warms the entry asynchronously
     * on a background executor so page loads never stall for 2.5s per subresource host.
     */
    fun checkCachedAndWarmAsync(ctx: Context, hostRaw: String): Boolean {
        val (dohUrl, active) = shouldFilter(ctx)
        if (!active) return false
        val host = normalizeHost(hostRaw) ?: return false

        val now = System.currentTimeMillis()
        synchronized(cacheLock) {
            if (lastResolverKey != dohUrl) {
                blockCache.evictAll()
                lastResolverKey = dohUrl
            }
            val entry = blockCache.get(host)
            if (entry != null && entry.expiresAtMs > now) {
                return entry.blocked
            }
        }

        val key = "$dohUrl|$host"
        if (inFlightHosts.add(key)) {
            warmupPool.execute {
                try {
                    val blocked = queryHostBlocked(dohUrl, host)
                    synchronized(cacheLock) {
                        if (lastResolverKey == dohUrl) {
                            blockCache.put(host, CacheEntry(blocked, System.currentTimeMillis() + CACHE_TTL_MS))
                        }
                    }
                } finally {
                    inFlightHosts.remove(key)
                }
            }
        }
        return false
    }

    /**
     * Synchronous DoH check (call only from background worker threads where blocking is acceptable).
     */
    fun isBlockedByActiveDns(ctx: Context, hostRaw: String): Boolean {
        val (dohUrl, active) = shouldFilter(ctx)
        if (!active) return false
        val host = normalizeHost(hostRaw) ?: return false

        val now = System.currentTimeMillis()
        synchronized(cacheLock) {
            if (lastResolverKey != dohUrl) {
                blockCache.evictAll()
                lastResolverKey = dohUrl
            }
            val entry = blockCache.get(host)
            if (entry != null && entry.expiresAtMs > now) {
                return entry.blocked
            }
        }

        val blocked = queryHostBlocked(dohUrl, host)
        synchronized(cacheLock) {
            if (lastResolverKey == dohUrl) {
                blockCache.put(host, CacheEntry(blocked, System.currentTimeMillis() + CACHE_TTL_MS))
            }
        }
        return blocked
    }

    private fun queryHostBlocked(dohUrl: String, host: String): Boolean {
        return runCatching {
            val req = Request.Builder()
                .url(jsonQueryUrl(dohUrl, host))
                .header("Accept", "application/dns-json")
                .build()
            client.newCall(req).execute().use { resp ->
                if (!resp.isSuccessful) return@use false
                val body = resp.body?.string().orEmpty()
                if (!body.trimStart().startsWith("{")) return@use false
                val json = JSONObject(body)
                val status = json.optInt("Status", 0)
                if (status == 3) return@use true // NXDOMAIN
                val answers = json.optJSONArray("Answer") ?: return@use false
                for (i in 0 until answers.length()) {
                    val data = answers.optJSONObject(i)?.optString("data").orEmpty().trim()
                    if (data == "0.0.0.0" || data == "::" || data == "127.0.0.1") {
                        return@use true
                    }
                }
                false
            }
        }.getOrDefault(false)
    }

    fun clearCache() {
        synchronized(cacheLock) {
            blockCache.evictAll()
            lastResolverKey = ""
        }
    }

    /** Sends a real live DoH lookup for `example.com` and measures latency. */
    fun testResolver(ctx: Context): DnsTestResult {
        val mode = ChromePrefs.getSecureDnsMode(ctx)
        val opt = DnsCatalog.find(mode)
        val dohUrl = getActiveDohUrl(ctx)
        if (dohUrl.isBlank()) {
            return DnsTestResult(true, opt.name, 0L, "Using device system DNS resolver.")
        }
        if (!dohUrl.startsWith("https://", true)) {
            return DnsTestResult(false, opt.name, 0L, "DoH endpoint must use https://")
        }
        val start = System.currentTimeMillis()
        return runCatching {
            val req = Request.Builder()
                .url(jsonQueryUrl(dohUrl, "example.com"))
                .header("Accept", "application/dns-json")
                .build()
            client.newCall(req).execute().use { resp ->
                val ms = System.currentTimeMillis() - start
                if (resp.isSuccessful) {
                    DnsTestResult(true, opt.name, ms, "DoH connected (${resp.code}) · ${ms}ms")
                } else {
                    val reachable = resp.code in listOf(400, 405, 415)
                    DnsTestResult(
                        reachable,
                        opt.name,
                        ms,
                        if (reachable) "DoH server reachable (wire-format DNS, ${ms}ms)" else "HTTP ${resp.code} from resolver"
                    )
                }
            }
        }.getOrElse { exc ->
            DnsTestResult(false, opt.name, System.currentTimeMillis() - start, exc.message ?: "Connection failed")
        }
    }
}
