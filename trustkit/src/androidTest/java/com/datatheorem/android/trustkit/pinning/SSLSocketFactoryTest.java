package com.datatheorem.android.trustkit.pinning;

import static junit.framework.Assert.assertTrue;
import static org.junit.Assert.fail;
import static org.junit.Assume.assumeTrue;
import static org.mockito.Matchers.any;
import static org.mockito.Matchers.anyInt;
import static org.mockito.Matchers.anyList;
import static org.mockito.Matchers.anyString;
import static org.mockito.Matchers.eq;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyZeroInteractions;

import android.content.Context;
import android.content.ContextWrapper;
import android.content.pm.ApplicationInfo;
import android.os.Build;
import androidx.test.platform.app.InstrumentationRegistry;
import com.datatheorem.android.trustkit.TestableTrustKit;
import com.datatheorem.android.trustkit.config.DomainPinningPolicy;
import com.datatheorem.android.trustkit.reporting.BackgroundReporter;
import com.google.android.gms.common.GooglePlayServicesNotAvailableException;
import com.google.android.gms.common.GooglePlayServicesRepairableException;
import com.google.android.gms.security.ProviderInstaller;
import java.io.IOException;
import java.net.Socket;
import java.security.cert.Certificate;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import javax.net.ssl.SSLHandshakeException;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import org.junit.Before;
import org.junit.BeforeClass;
import org.junit.Test;
import org.mockito.Mock;
import org.mockito.MockitoAnnotations;

/** Tests TrustKit's TLS handshakes with loopback certificate fixtures and public endpoints. */
@SuppressWarnings("unchecked")
public class SSLSocketFactoryTest {

    @Mock private BackgroundReporter mockReporter;

    private final Context context = InstrumentationRegistry.getInstrumentation().getContext();

    @BeforeClass
    public static void runOnceBeforeClass() {
        // Before API level 20, we need to update the security provider so that TLS 1.2 is enabled
        // in the SSLSocketFactory; otherwise some tests fail because the server requires TLS 1.2
        if (Build.VERSION.SDK_INT < 20) {
            try {
                ProviderInstaller.installIfNeeded(
                        InstrumentationRegistry.getInstrumentation().getContext());
            } catch (GooglePlayServicesRepairableException e) {
                e.printStackTrace();
            } catch (GooglePlayServicesNotAvailableException e) {
                e.printStackTrace();
            }
        }
    }

    @Before
    public void setUp() {
        MockitoAnnotations.initMocks(this);
        TestableTrustKit.reset();
    }

    private static Socket createSocketAndStartHandshake(
            SSLSocketFactory socketFactory, String serverHostname) throws IOException {
        SSLSocket socket = (SSLSocket) socketFactory.createSocket(serverHostname, 443);
        try {
            socket.startHandshake();
            return socket;
        } catch (IOException handshakeException) {
            try {
                socket.close();
            } catch (IOException closeException) {
                handshakeException.addSuppressed(closeException);
            }
            throw handshakeException;
        }
    }

    // region Tests for when the domain is pinned
    @Test
    public void testPinnedDomainExpiredChain() throws IOException {
        // Initialize TrustKit
        String serverHostname = "expired.badssl.com";
        TestableTrustKit.initializeWithNetworkSecurityConfiguration(
                InstrumentationRegistry.getInstrumentation().getContext(), mockReporter);

        // Create a TrustKit SocketFactory and ensure the connection fails
        SSLSocketFactory test = TestableTrustKit.getInstance().getSSLSocketFactory(serverHostname);
        boolean didReceiveHandshakeError = false;
        try {
            createSocketAndStartHandshake(test, serverHostname).close();
        } catch (SSLHandshakeException e) {
            if ((e.getCause() instanceof CertificateException
                    && !(e.getCause().getMessage().startsWith("Pin verification failed")))) {
                didReceiveHandshakeError = true;
            }
        }
        assertTrue(didReceiveHandshakeError);

        if (Build.VERSION.SDK_INT < 17) {
            // TrustKit does not do anything for API level < 17 hence there is no reporting
            return;
        }

        // Ensure the background reporter was called
        verify(mockReporter)
                .pinValidationFailed(
                        eq(serverHostname),
                        eq(0),
                        (List<X509Certificate>) org.mockito.Matchers.isNotNull(),
                        (List<X509Certificate>) org.mockito.Matchers.isNotNull(),
                        eq(
                                TestableTrustKit.getInstance()
                                        .getConfiguration()
                                        .getPolicyForHostname(serverHostname)),
                        eq(PinningValidationResult.FAILED_CERTIFICATE_CHAIN_NOT_TRUSTED));
    }

    @Test
    public void testPinnedDomainWrongHostnameChain() throws IOException {
        // Initialize TrustKit
        String serverHostname = "wrong.host.badssl.com";
        TestableTrustKit.initializeWithNetworkSecurityConfiguration(
                InstrumentationRegistry.getInstrumentation().getContext(), mockReporter);

        // Create a TrustKit SocketFactory and ensure the connection fails
        SSLSocketFactory test = TestableTrustKit.getInstance().getSSLSocketFactory(serverHostname);
        boolean didReceiveHandshakeError = false;
        try {
            createSocketAndStartHandshake(test, serverHostname).close();
        } catch (SSLHandshakeException e) {
            if ((e.getCause() instanceof CertificateException
                    && !(e.getCause().getMessage().startsWith("Pin verification failed")))) {
                didReceiveHandshakeError = true;
            }
        }
        assertTrue(didReceiveHandshakeError);

        if (Build.VERSION.SDK_INT < 17) {
            // TrustKit does not do anything for API level < 17 hence there is no reporting
            return;
        }

        // Ensure the background reporter was called
        verify(mockReporter)
                .pinValidationFailed(
                        eq(serverHostname),
                        eq(0),
                        (List<X509Certificate>) org.mockito.Matchers.isNotNull(),
                        (List<X509Certificate>) org.mockito.Matchers.isNotNull(),
                        eq(
                                TestableTrustKit.getInstance()
                                        .getConfiguration()
                                        .getPolicyForHostname(serverHostname)),
                        eq(PinningValidationResult.FAILED_CERTIFICATE_CHAIN_NOT_TRUSTED));
    }

    private void localHandshake(String hostname) throws Exception {
        SSLSocketFactory factory = TestableTrustKit.getInstance().getSSLSocketFactory(hostname);
        try (LocalTlsServer server = new LocalTlsServer(context)) {
            server.handshake(factory, hostname);
        }
    }

    private void assertConfiguredPinSucceeds(String hostname) throws Exception {
        TestableTrustKit.initializeWithNetworkSecurityConfiguration(context, mockReporter);
        assertTrue(
                TestableTrustKit.getInstance()
                        .getConfiguration()
                        .getPolicyForHostname(hostname)
                        .shouldEnforcePinning());
        localHandshake(hostname);
        verifyZeroInteractions(mockReporter);
    }

    @Test
    public void testPinnedDomainSuccessAnchor() throws Exception {
        assertConfiguredPinSucceeds("anchor.example.com");
    }

    @Test
    public void testPinnedDomainSuccessIntermediate() throws Exception {
        assertConfiguredPinSucceeds("intermediate.example.com");
    }

    @Test
    public void testPinnedDomainInvalidPin() throws IOException {
        if (Build.VERSION.SDK_INT < 17) {
            // TrustKit does not do anything for API level < 17 hence the connection will succeed
            return;
        }

        String serverHostname = "www.yahoo.com";
        TestableTrustKit.initializeWithNetworkSecurityConfiguration(
                InstrumentationRegistry.getInstrumentation().getContext(), mockReporter);

        // Create a TrustKit SocketFactory and ensure the connection fails
        SSLSocketFactory test = TestableTrustKit.getInstance().getSSLSocketFactory(serverHostname);
        boolean didReceivePinningError = false;
        try {
            createSocketAndStartHandshake(test, serverHostname).close();
        } catch (SSLHandshakeException e) {
            if ((e.getCause() instanceof CertificateException
                    && (e.getCause().getMessage().startsWith("Pin verification failed")))) {
                didReceivePinningError = true;
            }
        }
        assertTrue(didReceivePinningError);

        // Ensure the background reporter was called
        verify(mockReporter)
                .pinValidationFailed(
                        eq(serverHostname),
                        eq(0),
                        (List<X509Certificate>) org.mockito.Matchers.isNotNull(),
                        (List<X509Certificate>) org.mockito.Matchers.isNotNull(),
                        eq(
                                TestableTrustKit.getInstance()
                                        .getConfiguration()
                                        .getPolicyForHostname(serverHostname)),
                        eq(PinningValidationResult.FAILED));
    }

    @Test
    public void testPinnedDomainInvalidPinAndPinningNotEnforced() throws IOException {
        String serverHostname = "yahoo.com";
        TestableTrustKit.initializeWithNetworkSecurityConfiguration(
                InstrumentationRegistry.getInstrumentation().getContext(), mockReporter);

        // Create a TrustKit SocketFactory and ensure the connection succeeds
        SSLSocketFactory test = TestableTrustKit.getInstance().getSSLSocketFactory(serverHostname);
        Socket socket = createSocketAndStartHandshake(test, serverHostname);

        assertTrue(socket.isConnected());
        socket.close();

        if (Build.VERSION.SDK_INT < 17) {
            // TrustKit does not do anything for API level < 17 hence there is no reporting
            return;
        }

        // Ensure the background reporter was called
        verify(mockReporter)
                .pinValidationFailed(
                        eq(serverHostname),
                        eq(0),
                        (List<X509Certificate>) org.mockito.Matchers.isNotNull(),
                        (List<X509Certificate>) org.mockito.Matchers.isNotNull(),
                        eq(
                                TestableTrustKit.getInstance()
                                        .getConfiguration()
                                        .getPolicyForHostname(serverHostname)),
                        eq(PinningValidationResult.FAILED));
    }

    @Test
    public void testPinnedDomainInvalidPinAndPolicyExpired() throws IOException {
        String serverHostname = "login.yahoo.com";
        TestableTrustKit.initializeWithNetworkSecurityConfiguration(
                InstrumentationRegistry.getInstrumentation().getContext(), mockReporter);

        // Create a TrustKit SocketFactory and ensure the connection succeeds
        SSLSocketFactory test = TestableTrustKit.getInstance().getSSLSocketFactory(serverHostname);
        Socket socket = createSocketAndStartHandshake(test, serverHostname);

        assertTrue(socket.isConnected());
        socket.close();

        // Ensure the background reporter was NOT called
        verify(mockReporter, never())
                .pinValidationFailed(
                        anyString(),
                        anyInt(),
                        (List<X509Certificate>) any(),
                        (List<X509Certificate>) any(),
                        any(DomainPinningPolicy.class),
                        any(PinningValidationResult.class));
    }

    @Test
    public void testPinnedDomainUntrustedChainAndPinningNotEnforced() throws IOException {
        String serverHostname = "self-signed.badssl.com";
        TestableTrustKit.initializeWithNetworkSecurityConfiguration(
                InstrumentationRegistry.getInstrumentation().getContext(), mockReporter);

        // Create a TrustKit SocketFactory and ensure the connection fails
        SSLSocketFactory test = TestableTrustKit.getInstance().getSSLSocketFactory(serverHostname);
        boolean didReceiveHandshakeError = false;
        try {
            createSocketAndStartHandshake(test, serverHostname).close();
        } catch (SSLHandshakeException e) {
            if ((e.getCause() instanceof CertificateException
                    && !(e.getCause().getMessage().startsWith("Pin verification failed")))) {
                didReceiveHandshakeError = true;
            }
        }

        // Ensure the SSL handshake failed (but not because of a pinning error)
        assertTrue(didReceiveHandshakeError);

        if (Build.VERSION.SDK_INT < 17) {
            // TrustKit does not do anything for API level < 17 hence there is no reporting
            return;
        }

        // Ensure the background reporter was called
        verify(mockReporter)
                .pinValidationFailed(
                        eq(serverHostname),
                        eq(0),
                        (List<X509Certificate>) org.mockito.Matchers.isNotNull(),
                        (List<X509Certificate>) org.mockito.Matchers.isNotNull(),
                        eq(
                                TestableTrustKit.getInstance()
                                        .getConfiguration()
                                        .getPolicyForHostname(serverHostname)),
                        eq(PinningValidationResult.FAILED_CERTIFICATE_CHAIN_NOT_TRUSTED));
    }

    private void initWithDebugRoot(Context appContext, String pinnedHost, boolean overridePins)
            throws IOException, CertificateException {
        // From API 24 Android loads debug overrides from the manifest at process startup.
        assumeTrue(Build.VERSION.SDK_INT < 24);
        DomainPinningPolicy policy =
                new DomainPinningPolicy.Builder()
                        .setHostname(pinnedHost)
                        .setShouldEnforcePinning(true)
                        .setPublicKeyHashes(
                                new HashSet<>(
                                        Arrays.asList(
                                                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                                                "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA=")))
                        .build();
        Certificate root = LocalTlsServer.readCertificate(context, "okhttp_test_root");
        TestableTrustKit.init(
                Collections.singleton(policy),
                overridePins,
                Collections.singleton(root),
                appContext,
                mockReporter);
    }

    @Test
    public void testDebugOverridesInvalidPinButOverridePins() throws Exception {
        String host = "valid.trustkit.com";
        initWithDebugRoot(context, host, true);
        localHandshake(host);
        verifyZeroInteractions(mockReporter);
    }

    @Test
    public void testDebugOverridesButAppNotDebuggable() throws Exception {
        Context releaseContext =
                new ContextWrapper(context) {
                    @Override
                    public ApplicationInfo getApplicationInfo() {
                        ApplicationInfo info = new ApplicationInfo(super.getApplicationInfo());
                        info.flags &= ~ApplicationInfo.FLAG_DEBUGGABLE;
                        return info;
                    }
                };
        String host = "valid.trustkit.com";
        initWithDebugRoot(releaseContext, host, true);
        assertLocalHandshakeFails(
                host, PinningValidationResult.FAILED_CERTIFICATE_CHAIN_NOT_TRUSTED);
    }

    @Test
    public void testDebugOverridesInvalidPin() throws Exception {
        String host = "valid.trustkit.com";
        initWithDebugRoot(context, host, false);
        assertLocalHandshakeFails(host, PinningValidationResult.FAILED);
    }

    private void assertLocalHandshakeFails(String host, PinningValidationResult expected)
            throws Exception {
        try {
            localHandshake(host);
            fail("Expected the TLS handshake to fail for " + host);
        } catch (SSLHandshakeException expectedFailure) {
            assertTrue(expectedFailure.getCause() instanceof CertificateException);
        }
        verify(mockReporter)
                .pinValidationFailed(
                        eq(host),
                        eq(0),
                        anyList(),
                        anyList(),
                        eq(
                                TestableTrustKit.getInstance()
                                        .getConfiguration()
                                        .getPolicyForHostname(host)),
                        eq(expected));
    }
    // endregion

    // region Tests for when the domain is NOT pinned
    @Test
    public void testNonPinnedDomainUntrustedRootChain() throws IOException {
        String serverHostname = "self-signed.badssl.com";
        final DomainPinningPolicy domainPolicy =
                new DomainPinningPolicy.Builder()
                        .setHostname("other.domain.com")
                        .setShouldEnforcePinning(true)
                        .setPublicKeyHashes(
                                new HashSet<String>() {
                                    {
                                        // Wrong pins
                                        add("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=");
                                        add("BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=");
                                    }
                                })
                        .build();

        TestableTrustKit.init(
                new HashSet<DomainPinningPolicy>() {
                    {
                        add(domainPolicy);
                    }
                },
                InstrumentationRegistry.getInstrumentation().getContext(),
                mockReporter);

        // Create a TrustKit SocketFactory and ensure the connection fails
        // This means that TrustKit does not interfere with default certificate validation
        SSLSocketFactory test = TestableTrustKit.getInstance().getSSLSocketFactory(serverHostname);
        boolean didReceiveHandshakeError = false;
        try {
            createSocketAndStartHandshake(test, serverHostname).close();
        } catch (SSLHandshakeException e) {
            if ((e.getCause() instanceof CertificateException
                    && !(e.getCause().getMessage().startsWith("Pin verification failed")))) {
                didReceiveHandshakeError = true;
            }
        }
        assertTrue(didReceiveHandshakeError);

        // Ensure the background reporter was NOT called as we only want reports for pinned domains
        verify(mockReporter, never())
                .pinValidationFailed(
                        eq(serverHostname),
                        eq(0),
                        (List<X509Certificate>) org.mockito.Matchers.isNotNull(),
                        (List<X509Certificate>) org.mockito.Matchers.isNotNull(),
                        eq(
                                TestableTrustKit.getInstance()
                                        .getConfiguration()
                                        .getPolicyForHostname(serverHostname)),
                        eq(PinningValidationResult.FAILED));
    }

    @Test
    public void testNonPinnedDomainSuccess() throws IOException {
        // Initialize TrustKit
        String serverHostname = "overmind.datatheorem.com";
        TestableTrustKit.initializeWithNetworkSecurityConfiguration(
                InstrumentationRegistry.getInstrumentation().getContext(), mockReporter);

        // Create a TrustKit SocketFactory and ensure the connection succeeds
        SSLSocketFactory test = TestableTrustKit.getInstance().getSSLSocketFactory(serverHostname);
        Socket socket = createSocketAndStartHandshake(test, serverHostname);

        assertTrue(socket.isConnected());
        socket.close();

        // Ensure the background reporter was NOT called
        verify(mockReporter, never())
                .pinValidationFailed(
                        anyString(),
                        anyInt(),
                        (List<X509Certificate>) any(),
                        (List<X509Certificate>) any(),
                        any(DomainPinningPolicy.class),
                        any(PinningValidationResult.class));
    }

    @Test
    public void testDebugOverrides() throws Exception {
        initWithDebugRoot(context, "other.domain.com", false);
        localHandshake("unpinned.trustkit.com");
        verifyZeroInteractions(mockReporter);
    }

    @Test
    public void testDebugOverridesSystemCa() throws IOException, CertificateException {
        String serverHostname = "overmind.datatheorem.com";
        initWithDebugRoot(context, "other.domain.com", false);

        // Create a TrustKit SocketFactory and ensure the connection succeeds
        // This means that debug-overrides does not disable the System CAs
        SSLSocketFactory test = TestableTrustKit.getInstance().getSSLSocketFactory(serverHostname);
        Socket socket = createSocketAndStartHandshake(test, serverHostname);

        assertTrue(socket.isConnected());
        socket.close();

        // Ensure the background reporter was NOT called
        verify(mockReporter, never())
                .pinValidationFailed(
                        anyString(),
                        anyInt(),
                        (List<X509Certificate>) any(),
                        (List<X509Certificate>) any(),
                        any(DomainPinningPolicy.class),
                        any(PinningValidationResult.class));
    }
    // endregion
}
