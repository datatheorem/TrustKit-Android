package com.datatheorem.android.trustkit.pinning;

import android.content.Context;
import android.util.Base64;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.net.InetAddress;
import java.net.Socket;
import java.security.KeyFactory;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.cert.Certificate;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLHandshakeException;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;

/** A loopback-only TLS server. The bundled private key is for tests only. */
final class LocalTlsServer implements AutoCloseable {
    private final SSLServerSocket server;
    private final ExecutorService executor = Executors.newSingleThreadExecutor();
    private final Future<?> response;
    private volatile String negotiatedProtocol;

    LocalTlsServer(Context context) throws Exception {
        this(context, "TLSv1.2");
    }

    LocalTlsServer(Context context, String... protocols) throws Exception {
        Certificate[] chain = {
            readCertificate(context, "okhttp_test_cert"),
            readCertificate(context, "okhttp_test_intermediate")
        };
        StringBuilder pem = new StringBuilder();
        try (BufferedReader reader =
                new BufferedReader(
                        new InputStreamReader(openResource(context, "okhttp_test_key"), "UTF-8"))) {
            String line;
            while ((line = reader.readLine()) != null) {
                if (!line.startsWith("-----")) {
                    pem.append(line);
                }
            }
        }
        PrivateKey key =
                KeyFactory.getInstance("RSA")
                        .generatePrivate(
                                new PKCS8EncodedKeySpec(
                                        Base64.decode(pem.toString(), Base64.DEFAULT)));
        KeyStore keys = KeyStore.getInstance(KeyStore.getDefaultType());
        keys.load(null, null);
        char[] password = "test-only".toCharArray();
        keys.setKeyEntry("server", key, password, chain);
        KeyManagerFactory managers =
                KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        managers.init(keys, password);
        SSLContext ssl = SSLContext.getInstance("TLS");
        ssl.init(managers.getKeyManagers(), null, null);
        server =
                (SSLServerSocket)
                        ssl.getServerSocketFactory()
                                .createServerSocket(0, 1, InetAddress.getByName("127.0.0.1"));
        server.setEnabledProtocols(protocols);
        server.setSoTimeout(10000);
        response =
                executor.submit(
                        () -> {
                            try (SSLSocket socket = (SSLSocket) server.accept()) {
                                socket.setSoTimeout(10000);
                                socket.startHandshake();
                                negotiatedProtocol = socket.getSession().getProtocol();
                                BufferedReader request =
                                        new BufferedReader(
                                                new InputStreamReader(
                                                        socket.getInputStream(), "UTF-8"));
                                String line;
                                while ((line = request.readLine()) != null && !line.isEmpty()) {
                                    // Read the request headers before sending the response.
                                }
                                if (line == null) {
                                    return; // A handshake-only client has closed the connection.
                                }
                                socket.getOutputStream()
                                        .write(
                                                "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK"
                                                        .getBytes("UTF-8"));
                                socket.getOutputStream().flush();
                            } catch (SSLHandshakeException expectedForInvalidPins) {
                                // The client must reject the handshake when its pins do not match.
                            } catch (IOException error) {
                                throw new IllegalStateException("Local TLS server failed", error);
                            }
                        });
    }

    static Certificate readCertificate(Context context, String name)
            throws IOException, CertificateException {
        try (InputStream input = openResource(context, name)) {
            return CertificateFactory.getInstance("X.509").generateCertificate(input);
        }
    }

    private static InputStream openResource(Context context, String name) {
        int id = context.getResources().getIdentifier(name, "raw", context.getPackageName());
        return context.getResources().openRawResource(id);
    }

    String url(String hostname) {
        return "https://" + hostname + ":" + server.getLocalPort() + "/";
    }

    void handshake(SSLSocketFactory factory, String hostname) throws IOException {
        int port = server.getLocalPort();
        try (Socket tcp = new Socket(server.getInetAddress(), port);
                SSLSocket tls = (SSLSocket) factory.createSocket(tcp, hostname, port, true)) {
            tls.setSoTimeout(10000);
            tls.startHandshake();
        }
    }

    String negotiatedProtocol() {
        return negotiatedProtocol;
    }

    void awaitResponse() throws Exception {
        response.get(15, TimeUnit.SECONDS);
    }

    @Override
    public void close() throws IOException {
        server.close();
        executor.shutdownNow();
    }
}
