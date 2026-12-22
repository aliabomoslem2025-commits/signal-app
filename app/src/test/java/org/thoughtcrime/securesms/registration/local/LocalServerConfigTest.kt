package org.thoughtcrime.securesms.registration.local

import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class LocalServerConfigTest {
  @Test
  fun acceptsDashboardManagedStableServiceDomains() {
    val config = LocalServerConfig.parse(
      """
      {
        "mode": "LOCAL_LAN",
        "localAuthOnly": true,
        "services": {
          "signalApi": "https://api.myapp.com:9444",
          "localAuthApi": "https://auth.myapp.com:9443",
          "ntfy": "https://push.myapp.com:9445",
          "cdn0": "https://cdn0.myapp.com",
          "cdn2": "https://cdn2.myapp.com",
          "cdn3": "https://cdn3.myapp.com:9446",
          "storage": "https://storage.myapp.com:9446",
          "svr2": "https://svr2.myapp.com",
          "callingSfu": "https://call.myapp.com:9443",
          "tus": "https://uploads.myapp.com:9446"
        },
        "security": {
          "requireHttps": true,
          "allowCleartext": false,
          "validateCertificates": true,
          "trustedCaPem": "test-ca"
        }
      }
      """.trimIndent()
    )

    assertEquals("https://auth.myapp.com:9443", config.localAuthApiUrl)
    assertEquals("https://api.myapp.com:9444", config.signalApiUrl)
    assertEquals(10, config.serviceUrls.size)
  }

  @Test
  fun rejectsNumericServerAddresses() {
    val json = """
      {
        "mode": "LOCAL_LAN",
        "localAuthOnly": true,
        "services": {
          "signalApi": "https://192.0.2.10:9444",
          "localAuthApi": "https://auth.myapp.com:9443",
          "ntfy": "https://push.myapp.com:9445",
          "cdn0": "https://cdn0.myapp.com",
          "cdn2": "https://cdn2.myapp.com",
          "cdn3": "https://cdn3.myapp.com:9446",
          "storage": "https://storage.myapp.com:9446",
          "svr2": "https://svr2.myapp.com",
          "callingSfu": "https://call.myapp.com:9443",
          "tus": "https://uploads.myapp.com:9446"
        },
        "security": {
          "requireHttps": true,
          "allowCleartext": false,
          "validateCertificates": true,
          "trustedCaPem": "test-ca"
        }
      }
    """.trimIndent()

    assertThrows(IllegalArgumentException::class.java) {
      LocalServerConfig.parse(json)
    }
  }
}
