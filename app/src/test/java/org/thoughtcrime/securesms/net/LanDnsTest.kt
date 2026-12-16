package org.thoughtcrime.securesms.net

import okhttp3.Dns
import org.junit.Assert.assertEquals
import org.junit.Test
import java.net.InetAddress
import java.net.UnknownHostException

class LanDnsTest {
  @Test fun localAddressIsAccepted() {
    val address = InetAddress.getByAddress(byteArrayOf(192.toByte(), 168.toByte(), 1, 103))
    assertEquals(listOf(address), LanDns(Dns { listOf(address) }).lookup("api.myapp.com"))
  }

  @Test(expected = UnknownHostException::class)
  fun publicHostIsNotResolved() {
    LanDns(Dns { error("External DNS must not be queried") }).lookup("updates2.signal.org")
  }

  @Test(expected = UnknownHostException::class)
  fun mixedPublicAndPrivateAnswersAreRejected() {
    val privateAddress = InetAddress.getByAddress(byteArrayOf(10, 0, 0, 1))
    val publicAddress = InetAddress.getByAddress(byteArrayOf(8, 8, 8, 8))
    LanDns(Dns { listOf(privateAddress, publicAddress) }).lookup("api.myapp.com")
  }
}
