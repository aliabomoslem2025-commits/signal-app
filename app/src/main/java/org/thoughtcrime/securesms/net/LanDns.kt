package org.thoughtcrime.securesms.net

import okhttp3.Dns
import java.net.InetAddress
import java.net.UnknownHostException
import java.util.Locale

/** No public hostname lookup or public-address fallback for managed HTTP clients. */
class LanDns(private val delegate: Dns = Dns.SYSTEM) : Dns {
  override fun lookup(hostname: String): List<InetAddress> {
    if (!isLanHostname(hostname)) throw UnknownHostException("Non-LAN hostname blocked")
    val addresses = delegate.lookup(hostname)
    if (addresses.isEmpty() || addresses.any { !isLanAddress(it) }) {
      throw UnknownHostException("LAN hostname did not resolve exclusively to private addresses")
    }
    return addresses
  }

  companion object {
    internal fun isLanHostname(hostname: String): Boolean {
      val host = hostname.lowercase(Locale.ROOT)
      return host == "myapp.com" || host.endsWith(".myapp.com")
    }

    private fun isLanAddress(address: InetAddress): Boolean =
      !address.isAnyLocalAddress && !address.isMulticastAddress &&
        (address.isLoopbackAddress || address.isSiteLocalAddress || address.isLinkLocalAddress ||
          (address.address.size == 16 && (address.address[0].toInt() and 0xfe) == 0xfc))
  }
}
