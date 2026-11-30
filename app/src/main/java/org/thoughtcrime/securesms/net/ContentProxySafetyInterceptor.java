package org.thoughtcrime.securesms.net;

import androidx.annotation.NonNull;
import java.io.IOException;
import okhttp3.Interceptor;
import okhttp3.Response;

/**
 * Compatibility interceptor. The legacy content-proxy domain/redirect allowlist is disabled.
 */
public class ContentProxySafetyInterceptor implements Interceptor {
  @Override
  public @NonNull Response intercept(@NonNull Chain chain) throws IOException {
    return chain.proceed(chain.request());
  }
}
