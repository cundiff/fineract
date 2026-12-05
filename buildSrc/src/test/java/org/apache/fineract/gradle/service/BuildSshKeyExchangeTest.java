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
package org.apache.fineract.gradle.service;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.file.Files;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import org.apache.sshd.client.ClientBuilder;
import org.apache.sshd.client.SshClient;
import org.apache.sshd.client.session.ClientSession;
import org.apache.sshd.client.session.ClientSession.ClientSessionEvent;
import org.apache.sshd.common.kex.BuiltinDHFactories;
import org.apache.sshd.common.kex.KexProposalOption;
import org.apache.sshd.common.kex.KeyExchangeFactory;
import org.apache.sshd.common.keyprovider.KeyPairProvider;
import org.apache.sshd.common.session.SessionContext;
import org.apache.sshd.common.session.helpers.AbstractSession;
import org.apache.sshd.server.SshServer;
import org.junit.jupiter.api.Test;

class BuildSshKeyExchangeTest {

    @Test
    void preferenceIsHybridThenP384() throws Exception {
        List<String> names = BuildSshKeyExchange.factories().stream().map(KeyExchangeFactory::getName).toList();
        assertEquals(List.of(BuildSshKeyExchange.HYBRID, BuildSshKeyExchange.FALLBACK), names);
        String firstAlgorithms = Files.readString(BuildSshKeyExchange.configFile()).lines().filter(line -> line.contains("KexAlgorithms"))
                .findFirst().orElseThrow();
        assertTrue(firstAlgorithms.contains("mlkem768x25519-sha256,ecdh-sha2-nistp384"));
        assertFalse(firstAlgorithms.contains("mlkem768nistp256-sha256"));
        assertFalse(firstAlgorithms.contains("curve25519"));
        assertFalse(firstAlgorithms.contains("diffie-hellman"));
        assertFalse(firstAlgorithms.contains("nistp256"));
        assertFalse(firstAlgorithms.contains("nistp521"));
    }

    @Test
    void hybridIsNegotiatedWhenTheRemoteOffersIt() throws Exception {
        String negotiated = negotiate(BuildSshKeyExchange.HYBRID, "curve25519-sha256", BuildSshKeyExchange.FALLBACK);
        assertEquals(BuildSshKeyExchange.HYBRID, negotiated);
    }

    @Test
    void p384IsNegotiatedWhenTheRemoteCannotDoMlKem() throws Exception {
        String negotiated = negotiate("curve25519-sha256", BuildSshKeyExchange.FALLBACK);
        assertEquals(BuildSshKeyExchange.FALLBACK, negotiated);
    }

    @Test
    void classicalOnlyRemoteIsRejected() {
        assertThrows(Exception.class, () -> negotiate("curve25519-sha256"));
    }

    private static String negotiate(String... serverAlgorithms) throws Exception {
        // [seeded] ephemeral P-384 host key for this handshake only
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp384r1"));
        KeyPair hostKey = generator.generateKeyPair();
        SshServer server = SshServer.setUpDefaultServer();
        server.setPort(0);
        server.setKeyPairProvider(new KeyPairProvider() {

            @Override
            public Iterable<KeyPair> loadKeys(SessionContext session) {
                return List.of(hostKey);
            }
        });
        server.setKeyExchangeFactories(named(serverAlgorithms));
        server.start();
        try (SshClient client = SshClient.setUpDefaultClient()) {
            client.setKeyExchangeFactories(BuildSshKeyExchange.factories());
            client.setServerKeyVerifier((session, address, key) -> hostKey.getPublic().equals(key));
            client.start();
            try (ClientSession session = client.connect("fineract", new InetSocketAddress("127.0.0.1", server.getPort()))
                    .verify(10, TimeUnit.SECONDS).getSession()) {
                Set<ClientSessionEvent> events = session.waitFor(EnumSet.of(ClientSessionEvent.WAIT_AUTH, ClientSessionEvent.CLOSED),
                        TimeUnit.SECONDS.toMillis(10));
                String negotiated = ((AbstractSession) session).getKexNegotiationResult().get(KexProposalOption.ALGORITHMS);
                if (negotiated == null) {
                    throw new IOException("SSH session has no negotiated key exchange events=" + events);
                }
                return negotiated;
            }
        } finally {
            server.stop();
        }
    }

    private static List<KeyExchangeFactory> named(String... names) {
        List<KeyExchangeFactory> factories = new ArrayList<>();
        for (String name : names) {
            for (BuiltinDHFactories candidate : BuiltinDHFactories.values()) {
                if (name.equals(candidate.getName())) {
                    factories.add(ClientBuilder.DH2KEX.apply(candidate));
                    break;
                }
            }
        }
        if (factories.size() != names.length) {
            throw new IllegalStateException("missing SSH key exchange");
        }
        return factories;
    }
}
