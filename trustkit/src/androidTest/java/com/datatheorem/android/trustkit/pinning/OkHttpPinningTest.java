package com.datatheorem.android.trustkit.pinning;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;
import static org.junit.Assume.assumeTrue;
import static org.mockito.Matchers.anyList;
import static org.mockito.Matchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyZeroInteractions;

import android.content.Context;
import android.os.Build;
import androidx.test.platform.app.InstrumentationRegistry;
import com.datatheorem.android.trustkit.TestableTrustKit;
import com.datatheorem.android.trustkit.reporting.BackgroundReporter;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.net.InetAddress;
import java.net.Proxy;
import java.net.Socket;
import java.security.cert.CertificateException;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.concurrent.TimeUnit;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.Parameterized;

/** Verify pinning and TLS negotiation with TrustKit and the supported OkHttp runtimes. */
@RunWith(Parameterized.class)
public class OkHttpPinningTest {
    @Parameterized.Parameters(name = "{0}-{1}")
    public static Collection<Object[]> clients() {
        return Arrays.asList(
                new Object[][] {
                    {"TrustKit", "TLSv1.2"},
                    {"TrustKit", "TLSv1.3"},
                    {"OkHttp2", "TLSv1.2"},
                    {"OkHttp3Or4", "TLSv1.2"},
                    {"OkHttp3Or4", "TLSv1.3"}
                });
    }

    private final boolean legacy;
    private final boolean direct;
    private final String protocol;
    private BackgroundReporter reporter;
    private LocalTlsServer server;

    public OkHttpPinningTest(String client, String protocol) {
        legacy = "OkHttp2".equals(client);
        direct = "TrustKit".equals(client);
        this.protocol = protocol;
    }

    @Before
    public void setUp() throws Exception {
        TestableTrustKit.reset();
        SSLContext contextTls = SSLContext.getInstance("TLS");
        contextTls.init(null, null, null);
        boolean supported =
                Arrays.asList(contextTls.getSupportedSSLParameters().getProtocols())
                        .contains(protocol);
        if (Build.VERSION.SDK_INT >= 29) {
            assertTrue("Android 10+ must support " + protocol, supported);
        }
        assumeTrue("The TLS provider does not support " + protocol, supported);
        reporter = mock(BackgroundReporter.class);
        Context context = InstrumentationRegistry.getInstrumentation().getContext();
        TestableTrustKit.initializeWithNetworkSecurityConfiguration(context, reporter);
        server = new LocalTlsServer(context, protocol);
    }

    @After
    public void tearDown() throws Exception {
        try {
            if (server != null) {
                server.close();
            }
        } finally {
            TestableTrustKit.reset();
        }
    }

    @Test
    public void matchingPinSucceeds() throws Exception {
        assertEquals(200, execute("valid.trustkit.com"));
        server.awaitResponse();
        assertEquals(protocol, server.negotiatedProtocol());
        verifyZeroInteractions(reporter);
    }

    @Test
    public void prefersTls13WhenBothVersionsAreAvailable() throws Exception {
        assumeTrue("This test needs a TLS 1.3 client", "TLSv1.3".equals(protocol));
        server.close();
        Context context = InstrumentationRegistry.getInstrumentation().getContext();
        server = new LocalTlsServer(context, "TLSv1.2", "TLSv1.3");
        assertEquals(200, execute("valid.trustkit.com"));
        server.awaitResponse();
        assertEquals("TLSv1.3", server.negotiatedProtocol());
        verifyZeroInteractions(reporter);
    }

    @Test
    public void mismatchedPinFailsAndReports() throws Exception {
        String host = "invalid.trustkit.com";
        assertTrue(
                "The test policy must enforce pins",
                TestableTrustKit.getInstance()
                        .getConfiguration()
                        .getPolicyForHostname(host)
                        .shouldEnforcePinning());
        try {
            execute(host);
            fail("A mismatched pin must reject the connection");
        } catch (IOException error) {
            Throwable cause = error;
            while (cause != null && !(cause instanceof CertificateException)) {
                cause = cause.getCause();
            }
            assertTrue(
                    "Expected a certificate pinning failure: " + error,
                    cause != null && cause.getMessage().startsWith("Pin verification failed"));
        }
        verify(reporter)
                .pinValidationFailed(
                        eq(host),
                        eq(0),
                        anyList(),
                        anyList(),
                        eq(
                                TestableTrustKit.getInstance()
                                        .getConfiguration()
                                        .getPolicyForHostname(host)),
                        eq(PinningValidationResult.FAILED));
    }

    @Test
    public void unpinnedHostSucceeds() throws Exception {
        assertEquals(200, execute("unpinned.trustkit.com"));
        server.awaitResponse();
        assertEquals(protocol, server.negotiatedProtocol());
        verifyZeroInteractions(reporter);
    }

    private int execute(String host) throws IOException {
        if (direct) {
            java.net.URL url = new java.net.URL(server.url(host));
            try (Socket tcp = new Socket("127.0.0.1", url.getPort());
                    SSLSocket tls =
                            (SSLSocket)
                                    TestableTrustKit.getInstance()
                                            .getSSLSocketFactory(host)
                                            .createSocket(tcp, host, url.getPort(), true)) {
                tls.setSoTimeout(10000);
                tls.startHandshake();
                assertEquals(protocol, tls.getSession().getProtocol());
                tls.getOutputStream()
                        .write(
                                ("GET / HTTP/1.1\r\nHost: "
                                                + host
                                                + "\r\nConnection: close\r\n\r\n")
                                        .getBytes("UTF-8"));
                tls.getOutputStream().flush();
                BufferedReader response =
                        new BufferedReader(new InputStreamReader(tls.getInputStream(), "UTF-8"));
                return Integer.parseInt(response.readLine().split(" ")[1]);
            }
        }
        if (legacy) {
            com.squareup.okhttp.OkHttpClient client = new com.squareup.okhttp.OkHttpClient();
            client.setProxy(Proxy.NO_PROXY);
            client.setConnectionPool(new com.squareup.okhttp.ConnectionPool(0, 1000));
            client.setDns(name -> Collections.singletonList(InetAddress.getByName("127.0.0.1")));
            client.setSslSocketFactory(OkHttp2Helper.getSSLSocketFactory());
            client.interceptors().add(OkHttp2Helper.getPinningInterceptor());
            client.setFollowRedirects(false);
            client.setFollowSslRedirects(false);
            client.setRetryOnConnectionFailure(false);
            client.setConnectTimeout(10, TimeUnit.SECONDS);
            client.setReadTimeout(10, TimeUnit.SECONDS);
            try {
                com.squareup.okhttp.Response response =
                        client.newCall(
                                        new com.squareup.okhttp.Request.Builder()
                                                .url(server.url(host))
                                                .build())
                                .execute();
                try {
                    return response.code();
                } finally {
                    response.body().close();
                }
            } finally {
                client.getConnectionPool().evictAll();
                client.getDispatcher().getExecutorService().shutdownNow();
            }
        }
        okhttp3.OkHttpClient client =
                new okhttp3.OkHttpClient.Builder()
                        .proxy(Proxy.NO_PROXY)
                        .dns(name -> Collections.singletonList(InetAddress.getByName("127.0.0.1")))
                        .sslSocketFactory(
                                OkHttp3Helper.getSSLSocketFactory(),
                                OkHttp3Helper.getTrustManager())
                        .addInterceptor(OkHttp3Helper.getPinningInterceptor())
                        .followRedirects(false)
                        .followSslRedirects(false)
                        .retryOnConnectionFailure(false)
                        .connectTimeout(10, TimeUnit.SECONDS)
                        .readTimeout(10, TimeUnit.SECONDS)
                        .build();
        try (okhttp3.Response response =
                client.newCall(new okhttp3.Request.Builder().url(server.url(host)).build())
                        .execute()) {
            return response.code();
        } finally {
            client.connectionPool().evictAll();
            client.dispatcher().executorService().shutdownNow();
        }
    }
}
