package org.thoughtcrime.securesms.registration.local

import android.content.Context
import android.os.Bundle
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.repeatOnLifecycle
import kotlinx.coroutines.*
import org.json.JSONObject
import org.signal.core.ui.compose.theme.SignalTheme
import org.thoughtcrime.securesms.PassphraseRequiredActivity
import org.thoughtcrime.securesms.keyvalue.SignalStore
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.core.os.ConfigurationCompat
import org.thoughtcrime.securesms.util.DisplayCalendar
import java.time.OffsetDateTime
import java.util.Date
import java.util.Locale
import java.util.TimeZone
import java.util.UUID

private suspend fun requestOrg(context: Context, action: String, id: Long = 0, after: Long = 0, body: String = "", kind: String = "") = withContext(Dispatchers.IO) {
  check(SignalStore.account.isRegistered)
  val payload = JSONObject()
    .put("phone", requireNotNull(SignalStore.account.e164))
    .put("time", System.currentTimeMillis() / 1000)
    .put("nonce", UUID.randomUUID().toString())
    .put("action", action).put("id", id).put("after", after).put("body", body).put("kind", kind)
  LocalDeviceAuthClient(context).org(payload)
}

object OrgPresence {
  private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
  private var job: Job? = null

  @JvmStatic
  fun start(context: Context) {
    stop()
    job = scope.launch {
      while (isActive) {
        try {
          if (SignalStore.account.isRegistered) requestOrg(context, "heartbeat")
        } catch (cancelled: CancellationException) {
          throw cancelled
        } catch (_: Exception) {
          // A temporary LAN outage must not interrupt private chats.
        }
        delay(40000)
      }
    }
  }

  @JvmStatic
  fun stop() { job?.cancel() }
}

class OrgActivity : PassphraseRequiredActivity() {
  override fun onCreate(savedInstanceState: Bundle?, ready: Boolean) {
    super.onCreate(savedInstanceState, ready)
    setContent { SignalTheme { Rooms() } }
  }

  @Composable
  private fun Rooms() {
    val context = applicationContext
    val locale = ConfigurationCompat.getLocales(LocalConfiguration.current)[0] ?: Locale.getDefault()
    val fa = locale.language == "fa"
    var groupAllowed by remember { mutableStateOf(false) }
    var channelAllowed by remember { mutableStateOf(false) }
    var creating by remember { mutableStateOf("") }
    var title by remember { mutableStateOf("") }
    val owner = LocalLifecycleOwner.current
    var room by remember { mutableStateOf<JSONObject?>(null) }
    var cursors by remember(room) { mutableStateOf(listOf(0L)) }
    val id = room?.optLong("id") ?: 0L
    var verified by remember(id) { mutableStateOf(room?.optBoolean("verified") == true) }
    var creator by remember(id) { mutableStateOf(room?.optBoolean("creator") == true) }
    val cursor = cursors.last()
    var entries by remember(id, cursor) { mutableStateOf<List<JSONObject>>(emptyList()) }
    var draft by remember(id) { mutableStateOf("") }
    var sending by remember { mutableStateOf(false) }
    var revision by remember { mutableIntStateOf(0) }
    var failed by remember(id) { mutableStateOf(false) }
    var loading by remember(id, cursor) { mutableStateOf(true) }
    val scope = rememberCoroutineScope()
    LaunchedEffect(id, cursor, revision, owner) {
      owner.lifecycle.repeatOnLifecycle(Lifecycle.State.STARTED) {
        while (isActive) {
          try {
            val response = requestOrg(context, "list", id, cursor)
            if (id == 0L) {
              groupAllowed = response.optBoolean("createGroup")
              channelAllowed = response.optBoolean("createChannel")
            } else {
              verified = response.optBoolean("verified")
              creator = response.optBoolean("creator")
            }
            val a = response.getJSONArray("items")
            entries = List(a.length()) { a.getJSONObject(it) }
            failed = false
          } catch (cancelled: CancellationException) {
            throw cancelled
          } catch (_: Exception) {
            failed = true
            entries = emptyList()
          }
          loading = false
          delay(if (id == 0L) 30000 else 8000)
        }
      }
    }
    if (creating.isNotEmpty()) {
      val group = creating == "group"
      var rejected by remember { mutableStateOf(false) }
      AlertDialog(
        onDismissRequest = { if (!sending) creating = "" },
        title = { Text(if (group) (if (fa) "ساخت گروه" else "Create group") else (if (fa) "ساخت کانال" else "Create channel")) },
        text = {
          OutlinedTextField(
            value = title, onValueChange = { if (it.length <= 120) title = it },
            label = { Text(if (fa) "نام" else "Name") }, singleLine = true, enabled = !sending,
            isError = rejected, supportingText = { if (rejected) Text(if (fa) "اتصال و مجوز ساخت را بررسی کنید." else "Check your connection and permissions.") }
          )
        },
        confirmButton = {
          TextButton(enabled = !sending && title.isNotBlank(), onClick = {
            sending = true
            scope.launch {
              try {
                room = requestOrg(context, "create", body = title.trim(), kind = creating)
                creating = ""
                title = ""
              } catch (e: CancellationException) {
                throw e
              } catch (_: Exception) {
                rejected = true
              } finally {
                sending = false
              }
            }
          }) { Text(if (fa) "ساخت" else "Create") }
        },
        dismissButton = { TextButton(enabled = !sending, onClick = { creating = "" }) { Text(if (fa) "لغو" else "Cancel") } }
      )
    }
    BackHandler(room != null) { room = null }
    Surface(modifier = Modifier.fillMaxSize()) {
      Column(Modifier.safeDrawingPadding().imePadding().padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
        Row {
          TextButton(onClick = { if (room != null) room = null else finish() }) { Text("بازگشت") }
          if (verified) VerifiedMark()
          Text(room?.optString("title") ?: "گروه‌ها و کانال‌های سازمانی", style = MaterialTheme.typography.titleLarge)
        }
        Text("مدیر سامانه عضویت را کنترل می‌کند. پیام‌های این بخش روی سرور قابل خواندن‌اند.", style = MaterialTheme.typography.bodySmall)
        if (id == 0L && !failed && !loading && (groupAllowed || channelAllowed)) {
          Row {
            if (groupAllowed) TextButton(onClick = { creating = "group" }) { Text(if (fa) "＋ گروه" else "＋ Group") }
            if (channelAllowed) TextButton(onClick = { creating = "channel" }) { Text(if (fa) "＋ کانال" else "＋ Channel") }
          }
        }
        if (failed) Text("دریافت اطلاعات ناموفق بود. اتصال و عضویت را بررسی کنید.")
        if (loading) LinearProgressIndicator()
        if (!loading && !failed && entries.isEmpty()) Text(if (id == 0L) "هنوز عضو نیستید." else "پیامی برای نمایش وجود ندارد.")
        LazyColumn(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(10.dp)) {
          items(entries, key = { it.getLong("id") }) { item ->
            if (id == 0L) {
              OutlinedButton(onClick = { room = item }, modifier = Modifier.fillMaxWidth()) {
                if (item.optBoolean("verified")) VerifiedMark()
                Text((if (item.optString("kind") == "group") "گروه • " else "کانال • ") + item.optString("title"))
              }
            } else {
              Card(Modifier.fillMaxWidth()) {
                Column(Modifier.padding(14.dp)) {
                  Text(item.optString("author"), style = MaterialTheme.typography.labelLarge)
                  Text(item.optString("body"))
                  val timestamp = remember(item.optString("created"), locale) {
                    runCatching {
                      val instant = OffsetDateTime.parse(item.getString("created")).toInstant()
                      DisplayCalendar.format("yyyy/MM/dd HH:mm", locale, Date(instant.toEpochMilli()), TimeZone.getDefault())
                    }.getOrDefault("—")
                  }
                  Text(timestamp, style = MaterialTheme.typography.labelSmall)
                }
              }
            }
          }
        }
        Row {
          TextButton(onClick = { revision++ }) { Text("تازه‌سازی") }
          if (cursors.size > 1) TextButton(onClick = { cursors = cursors.dropLast(1) }) { Text("قبلی") }
          if (entries.size == 50) TextButton(onClick = { cursors = cursors + entries.last().getLong("id") }) { Text("بعدی") }
        }
        if (room?.optString("kind") == "group" || creator) {
          OutlinedTextField(value = draft, onValueChange = { if (it.length <= 4096) draft = it }, enabled = !sending, label = { Text("پیام سازمانی") }, maxLines = 4, modifier = Modifier.fillMaxWidth())
          Button(enabled = !sending && draft.isNotBlank(), onClick = {
            val text = draft
            sending = true
            scope.launch {
              try {
                requestOrg(context, "send", id, body = text)
                draft = ""
                cursors = listOf(0L)
                revision++
              } catch (cancelled: CancellationException) {
                throw cancelled
              } catch (_: Exception) {
                failed = true
              } finally {
                sending = false
              }
            }
          }) { Text("ارسال") }
        }
      }
    }
  }
}

@Composable
private fun VerifiedMark() {
  Text(
    "✓", color = Color.White,
    modifier = Modifier.padding(horizontal = 4.dp).semantics { contentDescription = "تأییدشده" }
      .background(Color(0xFF087BD9), androidx.compose.foundation.shape.CircleShape).padding(horizontal = 5.dp)
  )
}
