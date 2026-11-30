package org.thoughtcrime.securesms.net

import okhttp3.Interceptor
import okhttp3.Response
import org.thoughtcrime.securesms.registration.local.LocalServerConfig
import java.io.IOException
import java.net.URI
import java.util.Locale

/** Prevents network calls to arbitrary destinations before DNS or connection establishment. */
class LanOriginInterceptor(configuredUrls: Collection<String>) : Interceptor {
  private val allowed = configuredUrls.mapNotNull(::origin).toSet()

  fun allows(url: String): Boolean = origin(url)?.let { it in allowed } == true

  override fun intercept(chain: Interceptor.Chain): Response {
    val request = chain.request()
    if (!allows(request.url.toString())) {
      throw IOException("Request destination is not a configured LAN HTTPS origin")
    }
    return chain.proceed(request)
  }

  companion object {
    @JvmStatic
    fun forConfig(config: LocalServerConfig): LanOriginInterceptor = LanOriginInterceptor(
      listOf(config.signalApiUrl, config.localAuthApiUrl, config.ntfyBaseUrl,
        config.cdn0Url, config.cdn2Url, config.cdn3Url, config.storageUrl,
        config.cdsiUrl, config.svr2Url, config.callingSfuUrl, config.tusUrl)
    )

    private fun origin(value: String): Triple<String, String, Int>? {
      return try {
        val uri = URI(value)
        val host = uri.host?.lowercase(Locale.ROOT) ?: return null
        if (!uri.scheme.equals("https", true) || uri.rawUserInfo != null || uri.rawFragment != null) return null
        Triple("https", host, if (uri.port == -1) 443 else uri.port)
      } catch (_: Exception) {
        null
      }
    }
  }
}
