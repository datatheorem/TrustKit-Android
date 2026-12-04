# OkHttp 3's OkHttpClient.Builder.sslSocketFactory(SSLSocketFactory) overload finds the trust
# manager by reading a field named "delegate" on a wrapping socket factory. Keep that name so the
# overload still works in minified apps.
-keepclassmembers class com.datatheorem.android.trustkit.utils.TlsSocketFactory {
    javax.net.ssl.SSLSocketFactory delegate;
}
