/*
 * Copyright 2026 Signal Messenger, LLC
 * SPDX-License-Identifier: AGPL-3.0-only
 */

package org.thoughtcrime.securesms.mediakeyboard

import org.signal.core.util.Result
import org.signal.mediakeyboard.data.GifFetchError
import org.signal.mediakeyboard.data.GifKeyboardRepository
import org.signal.mediakeyboard.data.GifPage
import org.thoughtcrime.securesms.giph.model.GiphyImage

/**
 * The LAN build has no external GIF search provider.
 * Locally selected media is handled by the normal attachment pipeline.
 */
class SignalGifKeyboardRepository : GifKeyboardRepository {
  override suspend fun getGifs(query: String, offset: Int, limit: Int): Result<GifPage, GifFetchError> =
    Result.success(GifPage(gifs = emptyList(), hasMore = false))

  @Suppress("UNUSED_PARAMETER")
  fun getGiphyImage(id: String): GiphyImage? = null
}
