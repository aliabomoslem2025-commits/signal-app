package org.thoughtcrime.securesms.net

import okhttp3.HttpUrl
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import okhttp3.Interceptor
import okhttp3.Response
import org.thoughtcrime.securesms.registration.local.LocalServerConfig
import java.io.IOException

/** Reject non-configured HTTPS origins before any network exchange. */
class LanOriginInterceptor(configuredUrls: Collection<String>) : Interceptor {
  private val origins = configuredUrls.mapNotNull { it.toHttpUrlOrNull()?.let(::origin) }.toSet()

  private fun origin(url: HttpUrl): Pair<String, Int>? =
    if (url.isHttps && url.encodedUsername.isEmpty() && url.encodedPassword.isEmpty() &&
      LanDns.isLanHostname(url.host)
    ) url.host to url.port else null

  fun allows(url: String): Boolean =
    url.toHttpUrlOrNull()?.let(::origin)?.let { it in origins } == true

  override fun intercept(chain: Interceptor.Chain): Response {
    if (!allows(chain.request().url.toString())) {
      throw IOException("Request blocked by LAN-only origin policy")
    }
    return chain.proceed(chain.request())
  }

  companion object {
    @JvmStatic
    fun forConfig(config: LocalServerConfig): LanOriginInterceptor =
      LanOriginInterceptor(config.serviceUrls)
  }
}
