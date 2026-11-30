package org.thoughtcrime.securesms.net

import okhttp3.Interceptor
import okhttp3.Response
import org.thoughtcrime.securesms.registration.local.LocalServerConfig

/**
 * Compatibility shim. The app-level LAN origin allowlist is intentionally disabled.
 * HTTPS destination policy is left to the configured service clients and the network.
 */
class LanOriginInterceptor(
  @Suppress("UNUSED_PARAMETER") configuredUrls: Collection<String>
) : Interceptor {

  fun allows(@Suppress("UNUSED_PARAMETER") url: String): Boolean = true

  override fun intercept(chain: Interceptor.Chain): Response = chain.proceed(chain.request())

  companion object {
    @JvmStatic
    fun forConfig(@Suppress("UNUSED_PARAMETER") config: LocalServerConfig): LanOriginInterceptor =
      LanOriginInterceptor(emptyList())
  }
}
