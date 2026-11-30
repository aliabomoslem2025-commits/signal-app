package org.thoughtcrime.securesms.net

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class LanOriginInterceptorTest {
  private val policy = LanOriginInterceptor(listOf("https://api.myapp.com", "https://cdn3.myapp.com:8443"))

  @Test fun exactOriginsOnly() {
    assertTrue(policy.allows("https://API.myapp.com:443/v1/messages"))
    assertTrue(policy.allows("https://cdn3.myapp.com:8443/files/a?token=123"))
    listOf("http://api.myapp.com", "https://api.myapp.com:444", "https://api.myapp.com.evil.test",
      "https://api.myapp.com@evil.test", "https://evil.test", "https://api.myapp.com/#fragment",
      "https://cdn3.myapp.com", "//api.myapp.com").forEach { assertFalse(it, policy.allows(it)) }
  }
}
