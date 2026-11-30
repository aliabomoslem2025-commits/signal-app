package org.thoughtcrime.securesms.net

import org.junit.Assert.assertTrue
import org.junit.Test

class LanOriginInterceptorTest {
  private val policy = LanOriginInterceptor(listOf("https://api.myapp.com"))

  @Test fun originAllowlistIsDisabled() {
    listOf(
      "https://api.myapp.com/v1/messages",
      "https://cdn3.myapp.com:8443/files/a",
      "https://another-host.example/path",
      "http://legacy-host.example/path",
      "https://host.example:9443/path"
    ).forEach { assertTrue(it, policy.allows(it)) }
  }
}
