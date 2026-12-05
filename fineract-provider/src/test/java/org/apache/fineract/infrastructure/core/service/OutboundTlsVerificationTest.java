/**
 * Licensed to the Apache Software Foundation (ASF) under one
 * or more contributor license agreements. See the NOTICE file
 * distributed with this work for additional information
 * regarding copyright ownership. The ASF licenses this file
 * to you under the Apache License, Version 2.0 (the
 * "License"); you may not use this file except in compliance
 * with the License. You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing,
 * software distributed under the License is distributed on an
 * "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
 * KIND, either express or implied. See the License for the
 * specific language governing permissions and limitations
 * under the License.
 */
package org.apache.fineract.infrastructure.core.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.io.InputStream;
import java.io.OutputStream;
import java.lang.reflect.Method;
import java.math.BigInteger;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.security.cert.Certificate;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import java.util.Properties;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManagerFactory;
import okhttp3.OkHttpClient;
import okhttp3.Request;
import org.apache.fineract.infrastructure.campaigns.email.service.EmailMessageJobEmailServiceImpl;
import org.apache.fineract.infrastructure.configuration.data.SMTPCredentialsData;
import org.apache.fineract.infrastructure.core.config.FineractProperties;
import org.apache.fineract.infrastructure.core.config.OkHttp3Config;
import org.apache.fineract.infrastructure.reportmailingjob.service.ReportMailingJobEmailServiceImpl;
import org.apache.fineract.template.service.TrustModifier;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.junit.jupiter.api.Test;

class OutboundTlsVerificationTest {

    @Test
    public void defaultHttpClientRejectsAnUntrustedCertificate() throws Exception {
        Leaf leaf = ephemeralLeaf();
        OkHttpClient client = httpClient(false);
        assertThatThrownByCertificate(() -> client.x509TrustManager().checkServerTrusted(new X509Certificate[] { leaf.certificate }, "EC"));
        SSLSession session = mock(SSLSession.class);
        when(session.getPeerCertificates()).thenReturn(new Certificate[] { leaf.certificate });
        assertThat(client.hostnameVerifier().verify("evil.example", session)).isFalse();

        try (LocalTlsServer server = LocalTlsServer.start(leaf)) {
            Request request = new Request.Builder().url("https://127.0.0.1:" + server.port() + "/").build();
            assertThatThrownByCertificate(() -> client.newCall(request).execute());

            OkHttpClient insecure = httpClient(true);
            try (okhttp3.Response response = insecure.newCall(request).execute()) {
                assertThat(response.code()).isEqualTo(200);
            }
        }
    }

    @Test
    public void insecureHttpClientIsOffUnlessRequested() throws Exception {
        Properties main = load("/application.properties");
        Properties test = load("/application-test.properties");
        assertThat(main.getProperty("fineract.insecure-http-client")).isEqualTo("${FINERACT_INSECURE_HTTP_CLIENT:false}");
        assertThat(test.getProperty("fineract.insecure-http-client")).isEqualTo("false");

        Path yaml = Path.of("kubernetes/fineract-mifoscommunity-deployment.yml");
        if (!Files.exists(yaml)) {
            yaml = Path.of("../kubernetes/fineract-mifoscommunity-deployment.yml");
        }
        String snippet = Files.readString(yaml);
        assertThat(snippet).contains("proxy_ssl_verify on;");
        assertThat(snippet).doesNotContain("proxy_ssl_verify off;");
    }

    @Test
    public void templateConnectionsKeepThePlatformVerifier() throws Exception {
        HttpsURLConnection connection = (HttpsURLConnection) URI.create("https://example.com").toURL().openConnection();
        Object factory = connection.getSSLSocketFactory();
        Object verifier = connection.getHostnameVerifier();
        TrustModifier.relaxHostChecking(connection);
        assertThat(connection.getSSLSocketFactory()).isSameAs(factory);
        assertThat(connection.getHostnameVerifier()).isSameAs(verifier);
    }

    @Test
    public void smtpVerifiesTheChainInsteadOfAHostnameString() throws Exception {
        Properties report = invoke(new ReportMailingJobEmailServiceImpl(null), "getJavaMailProperties");
        assertVerified(report);

        Properties campaign = new Properties();
        campaign.setProperty("mail.smtp.ssl.trust", "mail.example");
        SMTPCredentialsData credentials = new SMTPCredentialsData().setHost("mail.example").setPort("465").setUseTLS(true);
        Method method = EmailMessageJobEmailServiceImpl.class.getDeclaredMethod("getJavaMailProperties", SMTPCredentialsData.class,
                Properties.class);
        method.setAccessible(true);
        method.invoke(new EmailMessageJobEmailServiceImpl(null), credentials, campaign);
        assertVerified(campaign);
        assertThat(campaign.getProperty("mail.smtp.starttls.enable")).isEqualTo("false");

        assertVerified(GmailBackedPlatformEmailService.smtpSessionProperties());
    }

    private static void assertVerified(Properties properties) {
        assertThat(properties.getProperty("mail.smtp.ssl.trust")).isNull();
        assertThat(properties.getProperty("mail.smtp.ssl.checkserveridentity")).isEqualTo("true");
    }

    private static Properties invoke(Object target, String name) throws Exception {
        Method method = target.getClass().getDeclaredMethod(name);
        method.setAccessible(true);
        return (Properties) method.invoke(target);
    }

    private static OkHttpClient httpClient(boolean insecure) throws Exception {
        FineractProperties properties = new FineractProperties();
        properties.setInsecureHttpClient(insecure);
        properties.setClientConnectTimeout(2);
        properties.setClientReadTimeout(2);
        properties.setClientWriteTimeout(2);
        return new OkHttp3Config(properties).okHttpClient();
    }

    private static void assertThatThrownByCertificate(ThrowingRunnable call) {
        Throwable thrown = org.assertj.core.api.Assertions.catchThrowable(call::run);
        assertThat(thrown).isNotNull();
        Throwable current = thrown;
        boolean certificateFailure = false;
        while (current != null) {
            if (current instanceof CertificateException || current instanceof javax.net.ssl.SSLHandshakeException
                    || String.valueOf(current.getMessage()).toLowerCase(java.util.Locale.ROOT).contains("cert")) {
                certificateFailure = true;
                break;
            }
            current = current.getCause();
        }
        assertThat(certificateFailure).isTrue();
    }

    private static Properties load(String resource) throws Exception {
        Properties properties = new Properties();
        try (InputStream input = OutboundTlsVerificationTest.class.getResourceAsStream(resource)) {
            assertThat(input).isNotNull();
            properties.load(input);
        }
        return properties;
    }

    private static Leaf ephemeralLeaf() throws Exception {
        if (java.security.Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
            java.security.Security.addProvider(new BouncyCastleProvider());
        }
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new java.security.spec.ECGenParameterSpec("secp384r1"));
        KeyPair keyPair = generator.generateKeyPair();
        X500Name name = new X500Name("CN=localhost");
        JcaX509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(name, BigInteger.ONE, Date.from(Instant.now()),
                Date.from(Instant.now().plus(Duration.ofDays(1))), name, keyPair.getPublic());
        X509Certificate certificate = new JcaX509CertificateConverter().setProvider(BouncyCastleProvider.PROVIDER_NAME)
                .getCertificate(builder.build(new JcaContentSignerBuilder("SHA384withECDSA").setProvider(BouncyCastleProvider.PROVIDER_NAME)
                        .build(keyPair.getPrivate())));
        return new Leaf(keyPair, certificate);
    }

    @FunctionalInterface
    private interface ThrowingRunnable {

        void run() throws Exception;
    }

    private static final class Leaf {

        private final KeyPair keyPair;
        private final X509Certificate certificate;

        private Leaf(KeyPair keyPair, X509Certificate certificate) {
            this.keyPair = keyPair;
            this.certificate = certificate;
        }
    }

    private static final class LocalTlsServer implements AutoCloseable {

        private final SSLServerSocket socket;
        private final Thread thread;

        private LocalTlsServer(SSLServerSocket socket, Thread thread) {
            this.socket = socket;
            this.thread = thread;
        }

        private static LocalTlsServer start(Leaf leaf) throws Exception {
            KeyStore keyStore = KeyStore.getInstance("PKCS12");
            keyStore.load(null, null);
            char[] password = "changeit".toCharArray();
            keyStore.setKeyEntry("leaf", leaf.keyPair.getPrivate(), password, new Certificate[] { leaf.certificate });
            KeyManagerFactory keyManagers = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
            keyManagers.init(keyStore, password);
            TrustManagerFactory trustManagers = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
            trustManagers.init(keyStore);
            SSLContext context = SSLContext.getInstance("TLS");
            context.init(keyManagers.getKeyManagers(), trustManagers.getTrustManagers(), new SecureRandom());
            SSLServerSocket socket = (SSLServerSocket) context.getServerSocketFactory().createServerSocket(0);
            Thread thread = new Thread(() -> acceptTwo(socket));
            thread.setDaemon(true);
            thread.start();
            return new LocalTlsServer(socket, thread);
        }

        private static void acceptTwo(SSLServerSocket socket) {
            for (int attempt = 0; attempt < 2; attempt++) {
                try (SSLSocket accepted = (SSLSocket) socket.accept()) {
                    accepted.startHandshake();
                    OutputStream out = accepted.getOutputStream();
                    out.write("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".getBytes(StandardCharsets.US_ASCII));
                    out.flush();
                } catch (Exception ignored) {
                    // A rejected handshake is asserted by the client.
                }
            }
        }

        private int port() {
            return socket.getLocalPort();
        }

        @Override
        public void close() throws Exception {
            socket.close();
            thread.join(1000);
        }
    }
}
