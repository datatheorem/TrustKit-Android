package com.datatheorem.android.trustkit.utils;

import androidx.annotation.RestrictTo;
import java.io.IOException;
import java.net.InetAddress;
import java.net.Socket;
import java.security.GeneralSecurityException;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.TrustManager;

/** Internal socket factory that permits TLS 1.2 and newer supported protocol versions. */
@RestrictTo(RestrictTo.Scope.LIBRARY)
public final class TlsSocketFactory extends SSLSocketFactory {
    private static final Pattern TLS_VERSION = Pattern.compile("TLSv([0-9]+)\\.([0-9]+)");
    private final SSLSocketFactory delegate;

    public TlsSocketFactory(TrustManager... trustManagers) {
        try {
            SSLContext context = SSLContext.getInstance("TLS");
            context.init(null, trustManagers, null);
            delegate = context.getSocketFactory();
        } catch (GeneralSecurityException error) {
            throw new IllegalStateException("TLS socket factory creation failed", error);
        }
    }

    // Allows protocol policy tests without replacing the process-wide security provider.
    TlsSocketFactory(SSLSocketFactory delegate) {
        this.delegate = delegate;
    }

    private Socket configure(Socket socket) throws IOException {
        try {
            SSLSocket tlsSocket = (SSLSocket) socket;
            List<String> protocols = new ArrayList<>();
            for (String protocol : tlsSocket.getSupportedProtocols()) {
                if (isTls12OrNewer(protocol)) {
                    protocols.add(protocol);
                }
            }
            if (protocols.isEmpty()) {
                throw new SSLException("The TLS provider does not support TLS 1.2 or newer");
            }
            tlsSocket.setEnabledProtocols(protocols.toArray(new String[0]));
            return tlsSocket;
        } catch (IOException | RuntimeException error) {
            try {
                socket.close();
            } catch (IOException closeError) {
                error.addSuppressed(closeError);
            }
            throw error;
        }
    }

    private static boolean isTls12OrNewer(String protocol) {
        Matcher version = TLS_VERSION.matcher(protocol);
        if (!version.matches()) {
            return false;
        }
        try {
            int major = Integer.parseInt(version.group(1));
            int minor = Integer.parseInt(version.group(2));
            return major > 1 || (major == 1 && minor >= 2);
        } catch (NumberFormatException error) {
            return false;
        }
    }

    @Override
    public String[] getDefaultCipherSuites() {
        return delegate.getDefaultCipherSuites();
    }

    @Override
    public String[] getSupportedCipherSuites() {
        return delegate.getSupportedCipherSuites();
    }

    @Override
    public Socket createSocket() throws IOException {
        return configure(delegate.createSocket());
    }

    @Override
    public Socket createSocket(String host, int port) throws IOException {
        return configure(delegate.createSocket(host, port));
    }

    @Override
    public Socket createSocket(String host, int port, InetAddress localHost, int localPort)
            throws IOException {
        return configure(delegate.createSocket(host, port, localHost, localPort));
    }

    @Override
    public Socket createSocket(InetAddress host, int port) throws IOException {
        return configure(delegate.createSocket(host, port));
    }

    @Override
    public Socket createSocket(InetAddress host, int port, InetAddress localHost, int localPort)
            throws IOException {
        return configure(delegate.createSocket(host, port, localHost, localPort));
    }

    @Override
    public Socket createSocket(Socket socket, String host, int port, boolean autoClose)
            throws IOException {
        return configure(delegate.createSocket(socket, host, port, autoClose));
    }
}
