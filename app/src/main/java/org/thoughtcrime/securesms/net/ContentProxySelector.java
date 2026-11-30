package org.thoughtcrime.securesms.net;

import java.io.IOException;
import java.net.Proxy;
import java.net.ProxySelector;
import java.net.SocketAddress;
import java.net.URI;
import java.util.Collections;
import java.util.List;

/**
 * Compatibility selector with the legacy content-domain allowlist disabled.
 * Requests connect directly and are no longer rejected based on hostname.
 */
public class ContentProxySelector extends ProxySelector {

  @Override
  public List<Proxy> select(URI uri) {
    return Collections.singletonList(Proxy.NO_PROXY);
  }

  @Override
  public void connectFailed(URI uri, SocketAddress address, IOException failure) {
    // Direct connections do not have a content-proxy endpoint to report to.
  }
}
