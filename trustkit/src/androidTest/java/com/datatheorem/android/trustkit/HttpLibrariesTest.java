package com.datatheorem.android.trustkit;

import static junit.framework.Assert.assertTrue;
import static org.junit.Assume.assumeFalse;
import static org.junit.Assume.assumeTrue;
import static org.mockito.Matchers.eq;
import static org.mockito.Mockito.verify;

import android.os.Build;
import androidx.test.platform.app.InstrumentationRegistry;
import com.datatheorem.android.trustkit.pinning.PinningValidationResult;
import com.datatheorem.android.trustkit.reporting.BackgroundReporter;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.net.MalformedURLException;
import java.net.URL;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.List;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLContext;
import okhttp3.OkHttpClient;
import okhttp3.Request;
import org.junit.Before;
import org.junit.Test;
import org.mockito.Mock;
import org.mockito.MockitoAnnotations;

@SuppressWarnings("unchecked")
public class HttpLibrariesTest {

    @Mock private BackgroundReporter reporter;

    private static final URL testUrl;

    static {
        try {
            // The network policy for the tests has invalid pins configured for this domain
            testUrl = new URL("https://www.yahoo.com");
        } catch (MalformedURLException e) {
            throw new RuntimeException("Should never happen");
        }
    }

    @Before
    public void setUp() {
        MockitoAnnotations.initMocks(this);
        TestableTrustKit.reset();
    }

    @Test
    public void testHttpsUrlConnectionWithTrustKit() throws MalformedURLException {
        if (Build.VERSION.SDK_INT < 17) {
            // No pinning validation at all for API level < 17
            return;
        }
        // Initialize TrustKit
        TestableTrustKit.initializeWithNetworkSecurityConfiguration(
                InstrumentationRegistry.getInstrumentation().getContext(), reporter);

        // Test a connection
        HttpsURLConnection connection = null;
        boolean didReceiveHandshakeError = false;
        try {
            connection = (HttpsURLConnection) testUrl.openConnection();
            connection.setSSLSocketFactory(
                    TestableTrustKit.getInstance().getSSLSocketFactory(testUrl.getHost()));

            InputStream inputStream = connection.getInputStream();
            InputStreamReader inputStreamReader = new InputStreamReader(inputStream);

            int data = inputStreamReader.read();
            while (data != -1) {
                data = inputStreamReader.read();
            }
        } catch (IOException e) {
            if ((e.getCause() instanceof CertificateException
                    && (e.getCause().getMessage().startsWith("Pin verification failed")))) {
                didReceiveHandshakeError = true;
            }
        } finally {
            if (connection != null) {
                connection.disconnect();
            }
        }

        assertTrue(didReceiveHandshakeError);

        // Ensure the reporter was called
        verify(reporter)
                .pinValidationFailed(
                        eq(testUrl.getHost()),
                        eq(0),
                        (List<X509Certificate>) org.mockito.Matchers.isNotNull(),
                        (List<X509Certificate>) org.mockito.Matchers.isNotNull(),
                        eq(
                                TestableTrustKit.getInstance()
                                        .getConfiguration()
                                        .getPolicyForHostname(testUrl.getHost())),
                        eq(PinningValidationResult.FAILED));
    }

    @Test
    public void testHttpsUrlConnectionWithTrustKitApiLevelUnder17() throws IOException {
        if (Build.VERSION.SDK_INT >= 17) {
            // This test is only useful for API level < 17
            return;
        }
        // Initialize TrustKit
        TestableTrustKit.initializeWithNetworkSecurityConfiguration(
                InstrumentationRegistry.getInstrumentation().getContext(), reporter);

        // Test a connection
        // Although the pins are invalid, the connection should succeed because TrustKit's pinning
        // functionality is not enabled on API level < 17
        HttpsURLConnection connection = null;
        try {
            connection = (HttpsURLConnection) testUrl.openConnection();
            connection.setSSLSocketFactory(
                    TestableTrustKit.getInstance().getSSLSocketFactory(testUrl.getHost()));

            InputStream inputStream = connection.getInputStream();
            InputStreamReader inputStreamReader = new InputStreamReader(inputStream);

            int data = inputStreamReader.read();
            while (data != -1) {
                data = inputStreamReader.read();
            }

        } finally {
            if (connection != null) {
                connection.disconnect();
            }
        }
    }

    @Test
    public void testOkhttp3WithTrustKit() throws MalformedURLException {
        if (Build.VERSION.SDK_INT < 17) {
            // No pinning validation at all for API level < 17
            return;
        }
        // Initialize TrustKit
        TestableTrustKit.initializeWithNetworkSecurityConfiguration(
                InstrumentationRegistry.getInstrumentation().getContext(), reporter);

        // Test a connection
        boolean didReceiveHandshakeError = false;
        OkHttpClient client =
                new OkHttpClient()
                        .newBuilder()
                        .sslSocketFactory(
                                TestableTrustKit.getInstance()
                                        .getSSLSocketFactory(testUrl.getHost()),
                                TestableTrustKit.getInstance().getTrustManager(testUrl.getHost()))
                        .build();
        try {
            Request request = new Request.Builder().url(testUrl).build();
            client.newCall(request).execute();
        } catch (IOException e) {
            if ((e.getCause() instanceof CertificateException
                    && (e.getCause().getMessage().startsWith("Pin verification failed")))) {
                didReceiveHandshakeError = true;
            }
        }

        assertTrue(didReceiveHandshakeError);

        // Ensure the reporter was called
        verify(reporter)
                .pinValidationFailed(
                        eq(testUrl.getHost()),
                        eq(0),
                        (List<X509Certificate>) org.mockito.Matchers.isNotNull(),
                        (List<X509Certificate>) org.mockito.Matchers.isNotNull(),
                        eq(
                                TestableTrustKit.getInstance()
                                        .getConfiguration()
                                        .getPolicyForHostname(testUrl.getHost())),
                        eq(PinningValidationResult.FAILED));
    }

    // OkHttp 3 still accepts a socket factory without a trust manager, and then reads the trust
    // manager by reflection through TlsSocketFactory's "delegate" field. OkHttp 4 on Android can
    // only do this for the platform's own factory class, so this runs with OkHttp 3 only.
    @Test
    @SuppressWarnings("deprecation")
    public void testOkhttp3WithTrustKitSocketFactoryOnly() throws Exception {
        assumeFalse("OkHttp 4 needs the trust manager overload", isOkHttp4OrNewer());
        assumeTrue(
                "OkHttp cannot read the trust manager from this platform's socket factory",
                canOkHttpReadPlatformTrustManager());
        // Initialize TrustKit
        TestableTrustKit.initializeWithNetworkSecurityConfiguration(
                InstrumentationRegistry.getInstrumentation().getContext(), reporter);

        // Building the client must not fail to extract the trust manager
        OkHttpClient client =
                new OkHttpClient.Builder()
                        .sslSocketFactory(
                                TestableTrustKit.getInstance()
                                        .getSSLSocketFactory(testUrl.getHost()))
                        .build();

        // Test a connection
        boolean didReceiveHandshakeError = false;
        try {
            Request request = new Request.Builder().url(testUrl).build();
            client.newCall(request).execute();
        } catch (IOException e) {
            if ((e.getCause() instanceof CertificateException
                    && (e.getCause().getMessage().startsWith("Pin verification failed")))) {
                didReceiveHandshakeError = true;
            }
        }

        assertTrue(didReceiveHandshakeError);

        // Ensure the reporter was called
        verify(reporter)
                .pinValidationFailed(
                        eq(testUrl.getHost()),
                        eq(0),
                        (List<X509Certificate>) org.mockito.Matchers.isNotNull(),
                        (List<X509Certificate>) org.mockito.Matchers.isNotNull(),
                        eq(
                                TestableTrustKit.getInstance()
                                        .getConfiguration()
                                        .getPolicyForHostname(testUrl.getHost())),
                        eq(PinningValidationResult.FAILED));
    }

    private static boolean isOkHttp4OrNewer() {
        try {
            // okhttp3.OkHttp was added in OkHttp 4.
            Class.forName("okhttp3.OkHttp");
            return true;
        } catch (ClassNotFoundException okHttp3) {
            return false;
        }
    }

    // Reading the trust manager relies on hidden platform fields that newer Android versions may
    // block. TrustKit's factory only needs to work wherever the platform's own factory does.
    @SuppressWarnings("deprecation")
    private static boolean canOkHttpReadPlatformTrustManager() throws Exception {
        SSLContext platformContext = SSLContext.getInstance("TLS");
        platformContext.init(null, null, null);
        try {
            new OkHttpClient.Builder().sslSocketFactory(platformContext.getSocketFactory());
            return true;
        } catch (IllegalStateException unsupported) {
            return false;
        }
    }

    // Also cover constructing the builder directly, using the explicit trust manager required by
    // 4.x.
    @Test
    public void testOkhttpWithTrustKitDirectBuilder() throws MalformedURLException {
        if (Build.VERSION.SDK_INT < 17) {
            // TrustKit does not do anything for API level < 17 hence the connection will succeed
            return;
        }
        // Initialize TrustKit
        TestableTrustKit.initializeWithNetworkSecurityConfiguration(
                InstrumentationRegistry.getInstrumentation().getContext(), reporter);

        // Test a connection
        boolean didReceiveHandshakeError = false;
        OkHttpClient client =
                new OkHttpClient.Builder()
                        .sslSocketFactory(
                                TestableTrustKit.getInstance()
                                        .getSSLSocketFactory(testUrl.getHost()),
                                TestableTrustKit.getInstance().getTrustManager(testUrl.getHost()))
                        .build();
        try {
            Request request = new Request.Builder().url(testUrl).build();
            client.newCall(request).execute();
        } catch (IOException e) {
            if ((e.getCause() instanceof CertificateException
                    && (e.getCause().getMessage().startsWith("Pin verification failed")))) {
                didReceiveHandshakeError = true;
            }
        }

        assertTrue(didReceiveHandshakeError);

        // Ensure the reporter was called
        verify(reporter)
                .pinValidationFailed(
                        eq(testUrl.getHost()),
                        eq(0),
                        (List<X509Certificate>) org.mockito.Matchers.isNotNull(),
                        (List<X509Certificate>) org.mockito.Matchers.isNotNull(),
                        eq(
                                TestableTrustKit.getInstance()
                                        .getConfiguration()
                                        .getPolicyForHostname(testUrl.getHost())),
                        eq(PinningValidationResult.FAILED));
    }
}
