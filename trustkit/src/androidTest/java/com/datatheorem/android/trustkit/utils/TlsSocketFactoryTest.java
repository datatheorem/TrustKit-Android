package com.datatheorem.android.trustkit.utils;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;
import static org.mockito.Matchers.any;
import static org.mockito.Matchers.anyBoolean;
import static org.mockito.Matchers.anyInt;
import static org.mockito.Matchers.anyString;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.net.InetAddress;
import java.net.Socket;
import java.util.Arrays;
import java.util.Collection;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.Parameterized;

/** Each overload must apply the same protocol policy, including layered sockets. */
@RunWith(Parameterized.class)
public class TlsSocketFactoryTest {
    @Parameterized.Parameters(name = "createSocket overload {0}")
    public static Collection<Object[]> overloads() {
        return Arrays.asList(new Object[][] {{0}, {1}, {2}, {3}, {4}, {5}});
    }

    private final int overload;

    public TlsSocketFactoryTest(int overload) {
        this.overload = overload;
    }

    private Socket createSocket(SSLSocketFactory factory) throws Exception {
        InetAddress loopback = InetAddress.getByName("127.0.0.1");
        switch (overload) {
            case 0:
                return factory.createSocket();
            case 1:
                return factory.createSocket("host", 443);
            case 2:
                return factory.createSocket("host", 443, loopback, 0);
            case 3:
                return factory.createSocket(loopback, 443);
            case 4:
                return factory.createSocket(loopback, 443, loopback, 0);
            case 5:
                return factory.createSocket(new Socket(), "host", 443, true);
            default:
                throw new AssertionError("Unknown overload");
        }
    }

    private SSLSocketFactory delegate(SSLSocket socket) throws Exception {
        SSLSocketFactory delegate = mock(SSLSocketFactory.class);
        when(delegate.createSocket()).thenReturn(socket);
        when(delegate.createSocket(anyString(), anyInt())).thenReturn(socket);
        when(delegate.createSocket(anyString(), anyInt(), any(InetAddress.class), anyInt()))
                .thenReturn(socket);
        when(delegate.createSocket(any(InetAddress.class), anyInt())).thenReturn(socket);
        when(delegate.createSocket(
                        any(InetAddress.class), anyInt(), any(InetAddress.class), anyInt()))
                .thenReturn(socket);
        when(delegate.createSocket(any(Socket.class), anyString(), anyInt(), anyBoolean()))
                .thenReturn(socket);
        return delegate;
    }

    @Test
    public void enablesTls12AndNewerOnly() throws Exception {
        SSLSocket socket = mock(SSLSocket.class);
        when(socket.getSupportedProtocols())
                .thenReturn(
                        new String[] {
                            "SSLv3",
                            "SSLv2Hello",
                            "TLSv1",
                            "TLSv1.1",
                            "TLSv1.2",
                            "TLSv1.3",
                            "TLSv1.4",
                            "TLSv2.0",
                            "unknown"
                        });
        assertSame(socket, createSocket(new TlsSocketFactory(delegate(socket))));
        verify(socket)
                .setEnabledProtocols(new String[] {"TLSv1.2", "TLSv1.3", "TLSv1.4", "TLSv2.0"});
        verify(socket, never()).close();
    }

    @Test
    public void retainsTls12OnOlderProviders() throws Exception {
        SSLSocket socket = mock(SSLSocket.class);
        when(socket.getSupportedProtocols())
                .thenReturn(new String[] {"TLSv1", "TLSv1.1", "TLSv1.2"});
        createSocket(new TlsSocketFactory(delegate(socket)));
        verify(socket).setEnabledProtocols(new String[] {"TLSv1.2"});
    }

    @Test
    public void rejectsProviderWithoutSecureProtocolAndClosesSocket() throws Exception {
        SSLSocket socket = mock(SSLSocket.class);
        when(socket.getSupportedProtocols()).thenReturn(new String[] {"SSLv3", "TLSv1", "TLSv1.1"});
        try {
            createSocket(new TlsSocketFactory(delegate(socket)));
            fail("A provider without TLS 1.2+ must fail closed");
        } catch (SSLException expected) {
            assertTrue(expected.getMessage().contains("TLS 1.2"));
        }
        verify(socket).close();
        verify(socket, never()).setEnabledProtocols(any(String[].class));
    }

    @Test
    public void closesSocketWhenProtocolConfigurationFails() throws Exception {
        SSLSocket socket = mock(SSLSocket.class);
        when(socket.getSupportedProtocols()).thenReturn(new String[] {"TLSv1.2"});
        IllegalArgumentException failure =
                new IllegalArgumentException("Provider rejected protocols");
        doThrow(failure).when(socket).setEnabledProtocols(any(String[].class));
        try {
            createSocket(new TlsSocketFactory(delegate(socket)));
            fail("A protocol configuration error must not return a socket");
        } catch (IllegalArgumentException expected) {
            assertSame(failure, expected);
        }
        verify(socket).close();
    }

    @Test
    public void preservesCipherSuites() throws Exception {
        SSLSocketFactory delegate = mock(SSLSocketFactory.class);
        String[] defaults = {"default"};
        String[] supported = {"supported"};
        when(delegate.getDefaultCipherSuites()).thenReturn(defaults);
        when(delegate.getSupportedCipherSuites()).thenReturn(supported);
        TlsSocketFactory factory = new TlsSocketFactory(delegate);
        assertArrayEquals(defaults, factory.getDefaultCipherSuites());
        assertArrayEquals(supported, factory.getSupportedCipherSuites());
    }
}
