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

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.Security;
import java.util.ArrayList;
import java.util.List;
import org.apache.sshd.client.ClientBuilder;
import org.apache.sshd.common.kex.BuiltinDHFactories;
import org.apache.sshd.common.kex.KeyExchangeFactory;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.eclipse.jgit.transport.SshSessionFactory;
import org.eclipse.jgit.transport.sshd.SshdSessionFactory;

/**
 * Key exchange list for the build-tool SSH client. The first algorithm is mlkem768x25519-sha256.
 * ecdh-sha2-nistp384 remains for a remote that cannot do ML-KEM. Classical-only algorithms are not
 * listed, and mlkem768nistp256-sha256 is not used.
 */
public final class BuildSshKeyExchange {

    public static final String HYBRID = "mlkem768x25519-sha256";
    public static final String FALLBACK = "ecdh-sha2-nistp384";
    public static final List<String> PREFERENCE = List.of(HYBRID, FALLBACK);

    private static Path configFile;

    private BuildSshKeyExchange() {}

    public static void install() {
        factories();
        try {
            Path config = configFile();
            SshdSessionFactory factory = new SshdSessionFactory() {

                @Override
                protected java.io.File getSshConfig(java.io.File sshDir) {
                    return config.toFile();
                }
            };
            SshSessionFactory.setInstance(factory);
        } catch (IOException e) {
            throw new IllegalStateException("Could not install the build SSH key exchange list", e);
        }
    }

    public static List<KeyExchangeFactory> factories() {
        registerCrypto();
        List<KeyExchangeFactory> factories = new ArrayList<>();
        for (String name : PREFERENCE) {
            BuiltinDHFactories match = null;
            for (BuiltinDHFactories candidate : BuiltinDHFactories.values()) {
                if (name.equals(candidate.getName())) {
                    match = candidate;
                    break;
                }
            }
            if (match == null || !match.isSupported()) {
                throw new IllegalStateException("SSH key exchange is not available: " + name);
            }
            factories.add(ClientBuilder.DH2KEX.apply(match));
        }
        return List.copyOf(factories);
    }

    public static Path configFile() throws IOException {
        if (configFile == null) {
            Path directory = Files.createTempDirectory("fineract-ssh-");
            configFile = directory.resolve("config");
            String userConfig = readUserConfig();
            String forced = "Host *\n    KexAlgorithms " + String.join(",", PREFERENCE) + "\n";
            String text = userConfig.isEmpty() ? forced : forced + "\n" + userConfig;
            Files.writeString(configFile, text, StandardCharsets.UTF_8);
        }
        return configFile;
    }

    private static void registerCrypto() {
        if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
            Security.addProvider(new BouncyCastleProvider());
        }
    }

    private static String readUserConfig() throws IOException {
        String home = System.getProperty("user.home");
        if (home == null || home.isEmpty()) {
            return "";
        }
        Path userConfig = Path.of(home, ".ssh", "config");
        if (!Files.isRegularFile(userConfig)) {
            return "";
        }
        return Files.readString(userConfig, StandardCharsets.UTF_8);
    }
}
