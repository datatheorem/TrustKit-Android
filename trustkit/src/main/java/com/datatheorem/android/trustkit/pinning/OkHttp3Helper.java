package com.datatheorem.android.trustkit.pinning;

import android.os.Build;
import androidx.annotation.NonNull;
import androidx.annotation.RequiresApi;
import com.datatheorem.android.trustkit.utils.TlsSocketFactory;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.X509TrustManager;
import okhttp3.Interceptor;
import okhttp3.Request;

/** Pinning support for OkHttp 3.x and 4.x, which both use the {@code okhttp3} package. */
public class OkHttp3Helper {
    private static X509TrustManager trustManager;

    static {
        if (Build.VERSION.SDK_INT < 17) {
            trustManager = SystemTrustManager.getInstance();
        } else {
            trustManager = new OkHttpRootTrustManager();
        }
    }

    /**
     * Retrieve an {@code SSLSSocketFactory} that implements SSL pinning validation based on the
     * current TrustKit configuration. It can be used with an OkHttpClient to add SSL pinning
     * validation to the connections.
     *
     * <p>The {@code SSLSocketFactory} is configured for the current TrustKit configuration and will
     * enforce the configuration's pinning policy. Pass {@link #getTrustManager()} as the second
     * argument to {@code OkHttpClient.Builder.sslSocketFactory}. Add {@link
     * #getPinningInterceptor()} as an application interceptor and disable HTTP and HTTPS redirects.
     */
    @NonNull
    public static SSLSocketFactory getSSLSocketFactory() {
        return new TlsSocketFactory(trustManager);
    }

    /**
     * Returns an {@link okhttp3.Interceptor} used to parse the hostname of the {@link Request} URL
     * and then save the hostname in the {@link OkHttpRootTrustManager} which will later be used for
     * Certificate Pinning.
     */
    @NonNull
    @RequiresApi(api = 17)
    public static Interceptor getPinningInterceptor() {
        return new OkHttp3PinningInterceptor((OkHttpRootTrustManager) trustManager);
    }

    /** Returns an instance of the {@link OkHttpRootTrustManager} used for Certificate Pinning. */
    @NonNull
    public static X509TrustManager getTrustManager() {
        return trustManager;
    }
}
