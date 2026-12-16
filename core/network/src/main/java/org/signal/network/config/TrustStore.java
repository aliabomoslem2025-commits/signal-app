/**
 * Copyright (C) 2014-2016 Open Whisper Systems
 *
 * Licensed according to the LICENSE file in this repository.
 */

package org.signal.network.config;

import java.io.InputStream;

/**
 * A class that represents a Java {@link java.security.KeyStore} and
 * its associated password.
 */
public interface TrustStore {
  public InputStream getKeyStoreInputStream();
  public String getKeyStorePassword();
  default String getKeyStoreType() { return "BKS"; }

  /**
   * Loads configured trust anchors without falling back
   * to the platform's public certificate store.
   */
  default java.security.KeyStore loadForTrustManager()
      throws java.security.KeyStoreException,
             java.security.NoSuchAlgorithmException,
             java.security.cert.CertificateException,
             java.io.IOException {

    java.security.KeyStore keyStore =
        java.security.KeyStore.getInstance(getKeyStoreType());

    try (java.io.InputStream input = getKeyStoreInputStream()) {
      if (input == null) {
        throw new java.io.IOException("Missing trust store");
      }

      keyStore.load(
          input,
          getKeyStorePassword().toCharArray()
      );
    }

    return keyStore;
  }

}

