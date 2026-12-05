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
package org.apache.fineract.infrastructure.core.config;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.security.KeyStore;
import java.security.Security;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.List;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLEngineResult;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.X509ExtendedTrustManager;
import org.bouncycastle.jsse.BCSSLEngine;
import org.bouncycastle.jsse.BCSSLParameters;
import org.bouncycastle.jsse.provider.BouncyCastleJsseProvider;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class HybridTlsTest {

    private static final int HYBRID_GROUP_ID = 0x11EC;
    private static final int P384_GROUP_ID = 0x0018;
    private static final int KEY_SHARE = 0x0033;
    private static final int SUPPORTED_GROUPS = 0x000A;
    private static final char[] KEYSTORE_PASSWORD = "openmf".toCharArray();

    private boolean bcWasAbsent;
    private boolean bcJsseWasAbsent;
    private SSLContext serverContext;
    private X509Certificate seededLeaf;

    @BeforeEach
    void setUp() throws Exception {
        bcWasAbsent = Security.getProvider("BC") == null;
        bcJsseWasAbsent = Security.getProvider(BouncyCastleJsseProvider.PROVIDER_NAME) == null;
        KeyStore keyStore = KeyStore.getInstance("JKS");
        try (InputStream input = HybridTlsTest.class.getResourceAsStream("/keystore.jks")) {
            assertThat(input).as("[seeded] keystore.jks").isNotNull();
            keyStore.load(input, KEYSTORE_PASSWORD);
        }
        seededLeaf = (X509Certificate) keyStore.getCertificate("selfsigned");
        KeyManagerFactory keyManagers = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        keyManagers.init(keyStore, KEYSTORE_PASSWORD);
        serverContext = HybridTls.serverContext(keyManagers.getKeyManagers(), null);
    }

    @AfterEach
    void restoreProviders() {
        HybridTls.removeServerProvider();
        if (bcJsseWasAbsent) {
            Security.removeProvider(BouncyCastleJsseProvider.PROVIDER_NAME);
        }
        if (bcWasAbsent) {
            Security.removeProvider("BC");
        }
    }

    @Test
    void preferenceIsHybridThenP384() {
        assertThat(HybridTls.namedGroups()).containsExactly(HybridTls.HYBRID_GROUP, HybridTls.FALLBACK_GROUP);
        assertThat(HybridTls.protocols()).containsExactly(HybridTls.PROTOCOL);
    }

    @Test
    void connectorProviderIsInstalledOnlyForStartup() throws Exception {
        HybridTls.installServerProvider();
        assertThat(SSLContext.getInstance("TLS").getProvider().getName()).isEqualTo(HybridTls.PROVIDER_NAME);
        HybridTls.removeServerProvider();
        assertThat(SSLContext.getInstance("TLS").getProvider().getName()).isEqualTo("SunJSSE");
    }

    @Test
    void replacingParametersCannotDropTheHybridGroup() throws Exception {
        SSLEngine server = serverEngine();
        SSLParameters replaced = new SSLParameters();
        replaced.setProtocols(new String[] { "TLSv1.2", "TLSv1.3" });
        server.setSSLParameters(replaced);
        server.setEnabledProtocols(new String[] { "TLSv1.2" });
        assertThat(server.getEnabledProtocols()).containsExactly(HybridTls.PROTOCOL);
        assertThat(server.getSSLParameters().getNamedGroups()).containsExactly(HybridTls.HYBRID_GROUP, HybridTls.FALLBACK_GROUP);
    }

    @Test
    void hybridWinsWhenThePeerListsP384First() throws Exception {
        Flight flight = handshake(new String[] { HybridTls.FALLBACK_GROUP, HybridTls.HYBRID_GROUP });
        List<Integer> clientGroups = supportedGroups(flight.clientBytes);
        assertThat(clientGroups).contains(P384_GROUP_ID, HYBRID_GROUP_ID);
        assertThat(clientGroups.indexOf(P384_GROUP_ID)).isLessThan(clientGroups.indexOf(HYBRID_GROUP_ID));
        assertThat(selectedGroup(flight.serverBytes)).isEqualTo(HYBRID_GROUP_ID);
    }

    @Test
    void hybridOnlyPeerNegotiatesTheHybridGroup() throws Exception {
        Flight flight = handshake(new String[] { HybridTls.HYBRID_GROUP });
        assertThat(selectedGroup(flight.serverBytes)).isEqualTo(HYBRID_GROUP_ID);
    }

    @Test
    void p384OnlyPeerNegotiatesP384() throws Exception {
        Flight flight = handshake(new String[] { HybridTls.FALLBACK_GROUP });
        assertThat(selectedGroup(flight.serverBytes)).isEqualTo(P384_GROUP_ID);
    }

    @ParameterizedTest
    @ValueSource(strings = { "X25519", "X448", "secp256r1", "secp521r1", "ffdhe2048", "ffdhe3072" })
    void classicalOnlyGroupsAreRejected(String group) {
        assertThatThrownBy(() -> handshake(new String[] { group })).isInstanceOf(SSLException.class);
    }

    private SSLEngine serverEngine() {
        SSLEngine server = serverContext.createSSLEngine();
        server.setUseClientMode(false);
        SSLParameters replaced = new SSLParameters();
        replaced.setProtocols(new String[] { "TLSv1.2", "TLSv1.3" });
        server.setSSLParameters(replaced);
        return server;
    }

    private Flight handshake(String[] clientGroups) throws Exception {
        SSLEngine client = clientEngine(clientGroups);
        SSLEngine server = serverEngine();
        ByteBuffer clientToServer = emptyPacket();
        ByteBuffer serverToClient = emptyPacket();
        ByteArrayOutputStream clientFlight = new ByteArrayOutputStream();
        ByteArrayOutputStream serverFlight = new ByteArrayOutputStream();
        client.beginHandshake();
        server.beginHandshake();
        for (int step = 0; step < 40; step++) {
            if (idle(client) && idle(server)) {
                return new Flight(clientFlight.toByteArray(), serverFlight.toByteArray());
            }
            boolean progress = false;
            progress |= unwrap(server, clientToServer);
            progress |= unwrap(client, serverToClient);
            progress |= wrap(client, clientToServer, clientFlight);
            progress |= wrap(server, serverToClient, serverFlight);
            progress |= tasks(client);
            progress |= tasks(server);
            if (idle(client) && idle(server)) {
                return new Flight(clientFlight.toByteArray(), serverFlight.toByteArray());
            }
            if (!progress) {
                throw new SSLException(
                        "handshake stalled client=" + client.getHandshakeStatus() + " server=" + server.getHandshakeStatus());
            }
        }
        throw new SSLException("handshake did not finish");
    }

    private SSLEngine clientEngine(String[] groups) throws java.security.GeneralSecurityException {
        HybridTls.ensureLibraries();
        SSLContext context = SSLContext.getInstance("TLS", BouncyCastleJsseProvider.PROVIDER_NAME);
        context.init(null, new javax.net.ssl.TrustManager[] { new SeededLeafTrust(seededLeaf) }, null);
        SSLEngine client = context.createSSLEngine();
        client.setUseClientMode(true);
        SSLParameters parameters = client.getSSLParameters();
        parameters.setProtocols(new String[] { HybridTls.PROTOCOL });
        parameters.setNamedGroups(groups);
        client.setSSLParameters(parameters);
        if (client instanceof BCSSLEngine bcEngine) {
            BCSSLParameters bcParameters = bcEngine.getParameters();
            bcParameters.setProtocols(new String[] { HybridTls.PROTOCOL });
            bcParameters.setNamedGroups(groups);
            bcEngine.setParameters(bcParameters);
        }
        return client;
    }

    private static boolean idle(SSLEngine engine) {
        return engine.getHandshakeStatus() == SSLEngineResult.HandshakeStatus.NOT_HANDSHAKING;
    }

    private static ByteBuffer emptyPacket() {
        ByteBuffer buffer = ByteBuffer.allocate(256 * 1024);
        buffer.flip();
        return buffer;
    }

    private static boolean wrap(SSLEngine engine, ByteBuffer packet, ByteArrayOutputStream copy) throws SSLException {
        if (engine.getHandshakeStatus() != SSLEngineResult.HandshakeStatus.NEED_WRAP || packet.hasRemaining()) {
            return false;
        }
        packet.clear();
        SSLEngineResult result = engine.wrap(ByteBuffer.allocate(0), packet);
        packet.flip();
        byte[] produced = new byte[packet.remaining()];
        packet.get(produced);
        copy.write(produced, 0, produced.length);
        packet.rewind();
        return result.bytesProduced() > 0;
    }

    private static boolean unwrap(SSLEngine engine, ByteBuffer packet) throws SSLException {
        boolean progress = false;
        while (packet.hasRemaining()) {
            SSLEngineResult.HandshakeStatus status = engine.getHandshakeStatus();
            if (status != SSLEngineResult.HandshakeStatus.NEED_UNWRAP && status != SSLEngineResult.HandshakeStatus.NEED_UNWRAP_AGAIN) {
                break;
            }
            SSLEngineResult result = engine.unwrap(packet, ByteBuffer.allocate(256 * 1024));
            progress = true;
            if (result.getStatus() != SSLEngineResult.Status.OK) {
                break;
            }
            tasks(engine);
        }
        if (!packet.hasRemaining()) {
            packet.clear();
            packet.flip();
        }
        return progress;
    }

    private static boolean tasks(SSLEngine engine) {
        boolean ran = false;
        Runnable task = engine.getDelegatedTask();
        while (task != null) {
            task.run();
            ran = true;
            task = engine.getDelegatedTask();
        }
        return ran;
    }

    private static int selectedGroup(byte[] serverFlight) {
        List<Integer> selected = keyShareGroups(serverFlight, 2);
        assertThat(selected).isNotEmpty();
        return selected.get(selected.size() - 1);
    }

    private static List<Integer> supportedGroups(byte[] clientFlight) {
        byte[] handshake = handshakePayload(clientFlight);
        int offset = 0;
        while (offset + 4 <= handshake.length) {
            int type = handshake[offset] & 0xff;
            int length = read24(handshake, offset + 1);
            int body = offset + 4;
            if (body + length > handshake.length) {
                break;
            }
            if (type == 1) {
                return groupListExtension(handshake, body, length, 1, SUPPORTED_GROUPS);
            }
            offset = body + length;
        }
        throw new AssertionError("client hello not found");
    }

    private static List<Integer> keyShareGroups(byte[] flight, int handshakeType) {
        byte[] handshake = handshakePayload(flight);
        List<Integer> groups = new ArrayList<>();
        int offset = 0;
        while (offset + 4 <= handshake.length) {
            int type = handshake[offset] & 0xff;
            int length = read24(handshake, offset + 1);
            int body = offset + 4;
            if (body + length > handshake.length) {
                break;
            }
            if (type == handshakeType) {
                groups.addAll(keyShareGroupsInBody(handshake, body, length, handshakeType));
            }
            offset = body + length;
        }
        if (groups.isEmpty()) {
            throw new AssertionError("handshake type " + handshakeType + " not found");
        }
        return groups;
    }

    private static List<Integer> keyShareGroupsInBody(byte[] data, int body, int length, int handshakeType) {
        int end = body + length;
        int position = body + 2 + 32;
        int sessionLength = data[position] & 0xff;
        position += 1 + sessionLength;
        if (handshakeType == 1) {
            int cipherLength = read16(data, position);
            position += 2 + cipherLength;
            int compressionLength = data[position] & 0xff;
            position += 1 + compressionLength;
        } else {
            position += 3;
        }
        int extensionsLength = read16(data, position);
        position += 2;
        int extensionsEnd = Math.min(end, position + extensionsLength);
        while (position + 4 <= extensionsEnd) {
            int extensionType = read16(data, position);
            int extensionLength = read16(data, position + 2);
            int extension = position + 4;
            if (extensionType == KEY_SHARE) {
                if (handshakeType != 1 && extensionLength == 2) {
                    return List.of(read16(data, extension));
                }
                return readKeyShareGroups(data, extension, extensionLength, handshakeType);
            }
            position = extension + extensionLength;
        }
        throw new AssertionError("key_share missing");
    }

    private static List<Integer> groupListExtension(byte[] data, int body, int length, int handshakeType, int wanted) {
        int end = body + length;
        int position = body + 2 + 32;
        int sessionLength = data[position] & 0xff;
        position += 1 + sessionLength;
        if (handshakeType == 1) {
            int cipherLength = read16(data, position);
            position += 2 + cipherLength;
            int compressionLength = data[position] & 0xff;
            position += 1 + compressionLength;
        }
        int extensionsLength = read16(data, position);
        position += 2;
        int extensionsEnd = Math.min(end, position + extensionsLength);
        while (position + 4 <= extensionsEnd) {
            int extensionType = read16(data, position);
            int extensionLength = read16(data, position + 2);
            int extension = position + 4;
            if (extensionType == wanted) {
                int listLength = read16(data, extension);
                List<Integer> groups = new ArrayList<>();
                int cursor = extension + 2;
                int listEnd = Math.min(extension + extensionLength, cursor + listLength);
                while (cursor + 2 <= listEnd) {
                    groups.add(read16(data, cursor));
                    cursor += 2;
                }
                return groups;
            }
            position = extension + extensionLength;
        }
        throw new AssertionError("extension " + wanted + " missing");
    }

    private static List<Integer> readKeyShareGroups(byte[] data, int offset, int length, int handshakeType) {
        List<Integer> groups = new ArrayList<>();
        int position = offset;
        int end = offset + length;
        if (handshakeType == 1) {
            int listLength = read16(data, position);
            position += 2;
            end = Math.min(end, position + listLength);
        }
        while (position + 4 <= end) {
            int group = read16(data, position);
            int shareLength = read16(data, position + 2);
            groups.add(group);
            position += 4 + shareLength;
            if (handshakeType != 1) {
                break;
            }
        }
        return groups;
    }

    private static byte[] handshakePayload(byte[] flight) {
        ByteArrayOutputStream payload = new ByteArrayOutputStream();
        int offset = 0;
        while (offset + 5 <= flight.length) {
            int type = flight[offset] & 0xff;
            int length = read16(flight, offset + 3);
            if (offset + 5 + length > flight.length) {
                break;
            }
            if (type == 22) {
                payload.write(flight, offset + 5, length);
            }
            offset += 5 + length;
        }
        return payload.toByteArray();
    }

    private static int read16(byte[] data, int offset) {
        return ((data[offset] & 0xff) << 8) | (data[offset + 1] & 0xff);
    }

    private static int read24(byte[] data, int offset) {
        return ((data[offset] & 0xff) << 16) | ((data[offset + 1] & 0xff) << 8) | (data[offset + 2] & 0xff);
    }

    private record Flight(byte[] clientBytes, byte[] serverBytes) {
    }

    /**
     * Trusts only the [seeded] local leaf. The leaf is expired; this manager does not apply a date check.
     */
    private static final class SeededLeafTrust extends X509ExtendedTrustManager {

        private final X509Certificate leaf;

        private SeededLeafTrust(X509Certificate leaf) {
            this.leaf = leaf;
        }

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType) throws CertificateException {
            throw new CertificateException("client authentication is not used");
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType) throws CertificateException {
            accept(chain);
        }

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType, java.net.Socket socket) throws CertificateException {
            throw new CertificateException("client authentication is not used");
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType, java.net.Socket socket) throws CertificateException {
            accept(chain);
        }

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType, SSLEngine engine) throws CertificateException {
            throw new CertificateException("client authentication is not used");
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType, SSLEngine engine) throws CertificateException {
            accept(chain);
        }

        @Override
        public X509Certificate[] getAcceptedIssuers() {
            return new X509Certificate[] { leaf };
        }

        private void accept(X509Certificate[] chain) throws CertificateException {
            if (chain == null || chain.length == 0 || !leaf.equals(chain[0])) {
                throw new CertificateException("peer certificate is not the [seeded] local leaf");
            }
        }
    }
}
