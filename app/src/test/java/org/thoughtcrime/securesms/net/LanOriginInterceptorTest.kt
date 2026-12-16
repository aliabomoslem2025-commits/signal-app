package org.thoughtcrime.securesms.net

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class LanOriginInterceptorTest {
  private val policy = LanOriginInterceptor(listOf("https://api.myapp.com", "https://cdn3.myapp.com:9446"))

  @Test fun onlyConfiguredHttpsOriginsAreAllowed() {
    listOf("https://api.myapp.com/v1/messages", "https://cdn3.myapp.com:9446/files/a")
      .forEach { assertTrue(it, policy.allows(it)) }
    listOf(
      "https://api.myapp.com:9444/v1/messages",
      "https://unconfigured.myapp.com",
      "https://api.myapp.com.example.org",
      "http://api.myapp.com",
      "https://user:pass@api.myapp.com",
      "https://192.168.1.103",
      "https://updates2.signal.org"
    ).forEach { assertFalse(it, policy.allows(it)) }
  }
}
