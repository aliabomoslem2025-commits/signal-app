/*
 * Copyright 2026 Signal Messenger, LLC
 * SPDX-License-Identifier: AGPL-3.0-only
 */

package org.thoughtcrime.securesms.conversation.v2.items

import android.app.Application
import android.text.SpannableString
import android.text.style.URLSpan
import org.junit.Assert.assertEquals
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.thoughtcrime.securesms.util.UrlClickHandler

@RunWith(RobolectricTestRunner::class)
@Config(manifest = Config.NONE, application = Application::class)
class V2ConversationItemUtilsTest {

  private val clickHandler = UrlClickHandler { false }

  @Test
  fun `linkifyUrlLinks - url in middle of body - linkified`() {
    val body = SpannableString("see https://myapp.com/foo for details")

    V2ConversationItemUtils.linkifyUrlLinks(body, true, clickHandler)

    assertEquals(listOf("https://myapp.com/foo"), body.urls())
  }

  @Test
  fun `linkifyUrlLinks - url at end of complete body - linkified`() {
    val body = SpannableString("see https://myapp.com/foo")

    V2ConversationItemUtils.linkifyUrlLinks(body, true, clickHandler, isBodyTruncated = false)

    assertEquals(listOf("https://myapp.com/foo"), body.urls())
  }

  @Test
  fun `linkifyUrlLinks - url at end of truncated body - not linkified`() {
    val body = SpannableString("see https://myapp.com/foo")

    V2ConversationItemUtils.linkifyUrlLinks(body, true, clickHandler, isBodyTruncated = true)

    assertEquals(emptyList<String>(), body.urls())
  }

  @Test
  fun `linkifyUrlLinks - truncated body - only trailing url is skipped`() {
    val body = SpannableString("https://myapp.com/one and https://myapp.com/two")

    V2ConversationItemUtils.linkifyUrlLinks(body, true, clickHandler, isBodyTruncated = true)

    assertEquals(listOf("https://myapp.com/one"), body.urls())
  }

  @Test
  fun `linkifyUrlLinks - truncated body with trailing text after url - linkified`() {
    val body = SpannableString("see https://myapp.com/foo and more")

    V2ConversationItemUtils.linkifyUrlLinks(body, true, clickHandler, isBodyTruncated = true)

    assertEquals(listOf("https://myapp.com/foo"), body.urls())
  }

  @Test
  fun `linkifyUrlLinks - truncated body cut after trailing punctuation - not linkified`() {
    val body = SpannableString("see https://myapp.com/foo?a=1,")

    V2ConversationItemUtils.linkifyUrlLinks(body, true, clickHandler, isBodyTruncated = true)

    assertEquals(emptyList<String>(), body.urls())
  }

  @Test
  fun `linkifyUrlLinks - truncated body cut after unbalanced closing bracket - not linkified`() {
    val body = SpannableString("see https://myapp.com/foo?a=1)")

    V2ConversationItemUtils.linkifyUrlLinks(body, true, clickHandler, isBodyTruncated = true)

    assertEquals(emptyList<String>(), body.urls())
  }

  @Test
  fun `linkifyUrlLinks - complete body ending in punctuation after url - linkified`() {
    val body = SpannableString("see https://myapp.com/foo.")

    V2ConversationItemUtils.linkifyUrlLinks(body, true, clickHandler, isBodyTruncated = false)

    assertEquals(listOf("https://myapp.com/foo"), body.urls())
  }

  private fun SpannableString.urls(): List<String> {
    return getSpans(0, length, URLSpan::class.java).sortedBy { getSpanStart(it) }.map { it.url }
  }
}
