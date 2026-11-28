/*
 * Copyright 2026 Signal Messenger, LLC
 * SPDX-License-Identifier: AGPL-3.0-only
 */

package org.thoughtcrime.securesms.pin

import android.util.Base64
import org.thoughtcrime.securesms.dependencies.AppDependencies
import org.thoughtcrime.securesms.keyvalue.SignalStore
import org.thoughtcrime.securesms.registration.local.LanHttpClient
import org.thoughtcrime.securesms.registration.local.LocalServerConfig
import org.whispersystems.signalservice.internal.push.AuthCredentials
import java.io.IOException

/**
 * Retrieves short-lived SVR service credentials from the self-hosted Signal API.
 *
 * The authenticated GET /v2/svr/auth route is a normal local REST endpoint.
 * It does not require the chat WebSocket and does not contact an SVR enclave.
 */
object LanSvrAuthorization {
  private val http by lazy { LanHttpClient(AppDependencies.application) }

  @JvmStatic
  @Throws(IOException::class)
  fun fetch(): AuthCredentials {
    val account = SignalStore.account
    if (!account.isRegistered) {
      throw IOException("Cannot request local SVR credentials before account registration")
    }

    val servicePassword = account.servicePassword
      ?: throw IOException("Signal service credentials are not available")

    val aci = try {
      account.requireAci().toString()
    } catch (e: Exception) {
      throw IOException("Registered account ACI is unavailable for local SVR authorization", e)
    }

    val basicUsername = if (account.deviceId == 1) aci else "$aci.${account.deviceId}"
    val basicAuthorization = "Basic " + Base64.encodeToString(
      "$basicUsername:$servicePassword".toByteArray(Charsets.UTF_8),
      Base64.NO_WRAP
    )

    val config = LocalServerConfig.load(AppDependencies.application)
    val response = http.request(
      config.signalApiUrl,
      "/v2/svr/auth",
      "GET",
      basicAuthorization
    )

    if (response.status != 200) {
      throw IOException("Local SVR credential endpoint returned HTTP ${response.status}")
    }

    val username = response.body.optString("username").trim()
    val password = response.body.optString("password").trim()

    // The Java server derives a 16-byte hex username and a timestamp:20-hex-character HMAC token.
    if (!Regex("^[0-9a-f]{32}$").matches(username)) {
      throw IOException("Local SVR credential endpoint returned an invalid username")
    }
    if (!Regex("^[0-9]{1,12}:[0-9a-f]{20}$").matches(password)) {
      throw IOException("Local SVR credential endpoint returned an invalid password token")
    }

    return AuthCredentials.create(username, password)
  }
}
