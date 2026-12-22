package org.thoughtcrime.securesms.registration.local

import android.content.Context
import android.util.Base64
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject
import org.signal.network.api.RegistrationApiV2.SessionMetadata
import org.signal.registration.LanDeviceNotAuthorizedException
import org.signal.registration.LanPasswordInvalidException
import org.signal.registration.LocalAuthCodeBus
import org.thoughtcrime.securesms.push.LocalServerTrustStore
import java.net.HttpURLConnection
import java.net.Proxy
import java.net.URL
import java.nio.charset.StandardCharsets
import java.security.KeyStore
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManagerFactory

/**
 * Device-only registration transport for the self-hosted Go local-auth sidecar.
 * Does not use SMS or the public Signal registration service.
 *
 * The code is not sufficient without a second Keystore signature at completion.
 */
class LocalDeviceAuthClient(context: Context) {
  private val app = context.applicationContext
  private val enrollmentKey = LocalDeviceAuthKeyStore(app)
  private val config: LocalServerConfig get() = LocalServerConfig.load(app)

  fun isChallengeSession(id: String): Boolean = LocalAuthSessionId.isChallengeSession(id)

  /**
   * The sidecar returns a signed `LAN1.` registration ticket. This client-side shape and
   * expiry check is advisory; the Java server and Local Auth sidecar remain authoritative for
   * signature, device binding, revocation and one-use checks.
   */
  fun isCompletedSession(id: String): Boolean = LocalAuthSessionId.isCompletedSession(id)

  suspend fun createSession(phone: String): SessionMetadata = withContext(Dispatchers.IO) {
    enrollmentKey.getOrCreateKeyPair()
    val challenge = post(
      "/v1/local-auth/challenge",
      JSONObject().put("phone", phone).put("androidId", enrollmentKey.androidId())
    )
    val state = JSONObject()
      .put("challengeId", challenge.getString("challengeId"))
      .put("nonce", challenge.getString("nonce"))
      .put("phone", phone)
      // Persist the server-issued expiry with the opaque challenge so a restored
      // registration flow cannot reuse a challenge that has already expired.
      .put("expiresAt", challenge.getString("expiresAt"))
    val id = LocalAuthCodeBus.CHALLENGE_SESSION_PREFIX + Base64.encodeToString(
      state.toString().toByteArray(StandardCharsets.UTF_8),
      Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING
    )
    require(isChallengeSession(id)) { "Local authorization returned an invalid or expired challenge" }
    metadata(id, allowed = true, verified = false)
  }

  suspend fun requestCode(id: String): SessionMetadata = withContext(Dispatchers.IO) {
    val state = decodeChallenge(id)
    val challengeId = state.getString("challengeId")
    val phone = state.getString("phone")
    val nonce = state.getString("nonce")
    val signature = enrollmentKey.signChallenge(challengeId, phone, nonce)
    val response = post(
      "/v1/local-auth/verify",
      JSONObject().put("challengeId", challengeId).put("signature", signature)
    )
    val code = response.getString("verificationCode")
    require(code.length == 6 && code.all { it in '0'..'9' }) { "Invalid LAN activation response" }
    require(response.has("passwordSetupRequired")) { "LAN server does not enforce password setup" }
    LocalAuthCodeBus.publish(id, code, response.getBoolean("passwordSetupRequired"))
    metadata(id, allowed = false, verified = false)
  }

  suspend fun complete(id: String, code: String, password: String, passwordConfirmation: String): SessionMetadata = withContext(Dispatchers.IO) {
    val state = decodeChallenge(id)
    val challengeId = state.getString("challengeId")
    val signature = enrollmentKey.signCompletion(
      challengeId,
      state.getString("phone"),
      state.getString("nonce"),
      code
    )
    val response = post(
      "/v1/local-auth/complete",
      JSONObject().put("challengeId", challengeId).put("code", code).put("signature", signature)
        .put("password", password).put("passwordConfirmation", passwordConfirmation)
    )
    val ticketId = response.getString("sessionId")
    if (!isCompletedSession(ticketId)) {
      throw LanDeviceNotAuthorizedException()
    }
    LocalAuthCodeBus.consume(id, code)
    metadata(ticketId, allowed = false, verified = true)
  }

  fun enrollmentInformation(): JSONObject = JSONObject()
    .put("androidId", enrollmentKey.androidId())
    .put("publicKeyPem", enrollmentKey.publicKeyPem())

  private fun metadata(id: String, allowed: Boolean, verified: Boolean) = SessionMetadata(
    id = id,
    nextSms = null,
    nextCall = null,
    nextVerificationAttempt = null,
    allowedToRequestCode = allowed,
    requestedInformation = emptyList(),
    verified = verified
  )

  private fun decodeChallenge(id: String): JSONObject {
    return LocalAuthSessionId.decodeChallenge(id)
      ?: throw IllegalArgumentException("Local authorization challenge is malformed or expired")
  }

  internal fun org(payload: JSONObject): JSONObject {
    val signed = payload.put("androidId", enrollmentKey.androidId()).toString()
    return post("/v1/local-auth/org", JSONObject().put("payload", signed).put("signature", enrollmentKey.signOrganization(signed)))
  }

  private fun post(path: String, body: JSONObject): JSONObject {
    val url = URL(config.localAuthApiUrl + path)
    require(url.protocol.equals("https", true)) { "Local authentication must use HTTPS" }
    val connection = (url.openConnection(Proxy.NO_PROXY) as HttpsURLConnection).apply {
      // Java's platform hostname verification stays enabled; only the explicit
      // bundled LAN CA is trusted. Do not disable certificate validation.
      val trustStore = LocalServerTrustStore(app)
      val store = KeyStore.getInstance("PKCS12")
      trustStore.getPkcs12KeyStoreInputStream().use { input ->
        store.load(input, trustStore.keyStorePassword.toCharArray())
      }
      val trustManagers = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply { init(store) }
      val tls = SSLContext.getInstance("TLS").apply { init(null, trustManagers.trustManagers, null) }
      sslSocketFactory = tls.socketFactory
      instanceFollowRedirects = false
      requestMethod = "POST"
      connectTimeout = 8000
      readTimeout = 8000
      doOutput = true
      useCaches = false
      setRequestProperty("Content-Type", "application/json")
      setRequestProperty("Accept", "application/json")
    }
    try {
      connection.outputStream.use { it.write(body.toString().toByteArray(StandardCharsets.UTF_8)) }
      val status = connection.responseCode
      val stream = if (status in 200..299) connection.inputStream else connection.errorStream
      val response = stream?.bufferedReader(StandardCharsets.UTF_8)?.use { it.readText() }.orEmpty()
      val parsed = if (response.isBlank()) JSONObject() else JSONObject(response)
      if (path == "/v1/local-auth/complete" && status == HttpURLConnection.HTTP_UNAUTHORIZED) {
        throw LanPasswordInvalidException()
      }
      if (status == HttpURLConnection.HTTP_UNAUTHORIZED || status == HttpURLConnection.HTTP_FORBIDDEN) {
        throw LanDeviceNotAuthorizedException()
      }
      if (status !in 200..299) {
        throw IllegalStateException("LAN authentication failed (HTTP $status)")
      }
      return parsed
    } finally {
      connection.disconnect()
    }
  }
}
