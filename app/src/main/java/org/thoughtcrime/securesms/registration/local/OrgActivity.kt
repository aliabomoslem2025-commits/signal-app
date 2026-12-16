package org.thoughtcrime.securesms.registration.local

import android.content.Context
import android.os.Bundle
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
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
import java.util.UUID

private suspend fun requestOrg(context: Context, action: String, id: Long = 0, after: Long = 0, body: String = "") = withContext(Dispatchers.IO) {
  check(SignalStore.account.isRegistered)
  val payload = JSONObject()
    .put("phone", requireNotNull(SignalStore.account.e164))
    .put("time", System.currentTimeMillis() / 1000)
    .put("nonce", UUID.randomUUID().toString())
    .put("action", action).put("id", id).put("after", after).put("body", body)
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
    val owner = LocalLifecycleOwner.current
    var room by remember { mutableStateOf<JSONObject?>(null) }
    var cursors by remember(room) { mutableStateOf(listOf(0L)) }
    val id = room?.optLong("id") ?: 0L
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
            val a = requestOrg(context, "list", id, cursor).getJSONArray("items")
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
    BackHandler(room != null) { room = null }
    Surface(modifier = Modifier.fillMaxSize()) {
      Column(Modifier.safeDrawingPadding().imePadding().padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
        Row {
          TextButton(onClick = { if (room != null) room = null else finish() }) { Text("بازگشت") }
          Text(room?.optString("title") ?: "گروه‌ها و کانال‌های سازمانی", style = MaterialTheme.typography.titleLarge)
        }
        Text("مدیر سامانه عضویت را کنترل می‌کند. پیام‌های این بخش روی سرور قابل خواندن‌اند.", style = MaterialTheme.typography.bodySmall)
        if (failed) Text("دریافت اطلاعات ناموفق بود. اتصال و عضویت را بررسی کنید.")
        if (loading) LinearProgressIndicator()
        if (!loading && !failed && entries.isEmpty()) Text(if (id == 0L) "هنوز عضو نیستید." else "پیامی برای نمایش وجود ندارد.")
        LazyColumn(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(10.dp)) {
          items(entries, key = { it.getLong("id") }) { item ->
            if (id == 0L) {
              OutlinedButton(onClick = { room = item }, modifier = Modifier.fillMaxWidth()) {
                Text((if (item.optString("kind") == "group") "گروه • " else "کانال • ") + item.optString("title"))
              }
            } else {
              Card(Modifier.fillMaxWidth()) {
                Column(Modifier.padding(14.dp)) {
                  Text(item.optString("author"), style = MaterialTheme.typography.labelLarge)
                  Text(item.optString("body"))
                  Text(item.optString("created").take(16).replace('T', ' ') + " UTC", style = MaterialTheme.typography.labelSmall)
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
        if (room?.optString("kind") == "group") {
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
