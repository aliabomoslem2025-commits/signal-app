package org.thoughtcrime.securesms.net

import java.net.Proxy
import java.net.URI
import org.junit.Assert.assertEquals
import org.junit.Test

class ContentProxySelectorTest {
  @Test fun allDestinationsUseDirectConnection() {
    val selector = ContentProxySelector()

    listOf(
      "https://giphy.com/media/example",
      "https://cdn.example.net/file.mp4",
      "https://lan-storage.example/files/1",
      "http://localhost:8080/health"
    ).forEach { url ->
      assertEquals(url, listOf(Proxy.NO_PROXY), selector.select(URI.create(url)))
    }
  }
}
